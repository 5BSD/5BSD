/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/types.h>
#include <stdbool.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>
#include "fabric_pool.h"

struct pool_task {
	fabric_pool_operation *run;
	void *cookie;
};
struct pool_worker {
	struct fabric_pool *pool;
	pthread_t thread;
	struct pool_task *task;
	uint64_t id;
	int error;
	bool done;
};
struct fabric_pool {
	struct fabric_queue *queue;
	struct pool_worker *workers;
	size_t nthreads;
	int wake[2];
	/* Protect only thread mailboxes/stop/notification. No operation executes
	 * under this lock; queue access remains event-loop-only. No other lock is
	 * acquired here. Pipe I/O is nonblocking while holding the lock. */
	pthread_mutex_t mutex;
	pthread_cond_t changed;
	bool stop;
};

static void
must(int error)
{
	/* These failures invalidate ownership/wakeup invariants. */
	if (error != 0)
		abort();
}

static void
notify(struct fabric_pool *p)
{
	const unsigned char byte = 1;
	ssize_t n;

	do {
		n = write(p->wake[1], &byte, sizeof(byte));
	} while (n == -1 && errno == EINTR);
	/* A full pipe is already readable; mailbox state carries the result. */
	if (n != sizeof(byte) && !(n == -1 && errno == EAGAIN))
		abort();
}

static void *
worker(void *argument)
{
	struct pool_worker *w = argument;
	struct fabric_pool *p = w->pool;
	struct pool_task *task;
	int error;

	must(pthread_mutex_lock(&p->mutex));
	for (;;) {
		while (!p->stop && (w->task == NULL || w->done))
			must(pthread_cond_wait(&p->changed, &p->mutex));
		if (p->stop)
			break;
		task = w->task;
		must(pthread_mutex_unlock(&p->mutex));
		error = task->run(task->cookie);
		must(pthread_mutex_lock(&p->mutex));
		w->error = error >= 0 && error <= ELAST ? error : EPROTO;
		w->done = true;
		notify(p);
	}
	must(pthread_mutex_unlock(&p->mutex));
	return (NULL);
}

static void
stop_threads(struct fabric_pool *p, size_t count)
{
	size_t i;

	must(pthread_mutex_lock(&p->mutex));
	p->stop = true;
	must(pthread_cond_broadcast(&p->changed));
	must(pthread_mutex_unlock(&p->mutex));
	for (i = 0; i < count; i++)
		must(pthread_join(p->workers[i].thread, NULL));
}

int
fabric_pool_create(size_t threads, size_t jobs, size_t keys, struct fabric_pool **out)
{
	struct fabric_pool *p;
	size_t i;
	int error;

	if (out == NULL || threads == 0 || threads > jobs)
		return (EINVAL);
	if (threads > SIZE_MAX / sizeof(struct pool_worker))
		return (EOVERFLOW);
	p = calloc(1, sizeof(*p));
	if (p == NULL)
		return (ENOMEM);
	error = fabric_queue_create(jobs, keys, &p->queue);
	if (error != 0)
		goto free_pool;
	p->workers = calloc(threads, sizeof(*p->workers));
	if (p->workers == NULL) {
		error = ENOMEM;
		goto free_queue;
	}
	error = pthread_mutex_init(&p->mutex, NULL);
	if (error != 0)
		goto free_workers;
	error = pthread_cond_init(&p->changed, NULL);
	if (error != 0)
		goto free_mutex;
	if (pipe2(p->wake, O_NONBLOCK | O_CLOEXEC | O_CLOFORK) == -1) {
		error = errno;
		goto free_condition;
	}
	p->nthreads = threads;
	for (i = 0; i < threads; i++) {
		p->workers[i].pool = p;
		error = pthread_create(&p->workers[i].thread, NULL, worker, &p->workers[i]);
		if (error != 0) {
			stop_threads(p, i);
			must(close(p->wake[0]));
			must(close(p->wake[1]));
			goto free_condition;
		}
	}
	*out = p;
	return (0);
free_condition:
	must(pthread_cond_destroy(&p->changed));
free_mutex:
	must(pthread_mutex_destroy(&p->mutex));
free_workers:
	free(p->workers);
free_queue:
	must(fabric_queue_destroy(p->queue));
free_pool:
	free(p);
	return (error);
}

int
fabric_pool_fd(const struct fabric_pool *p)
{
	if (p == NULL)
		return (errno = EINVAL, -1);
	return (p->wake[0]);
}

/* Event-loop-only, with mailbox lock held. */
static void
dispatch(struct fabric_pool *p)
{
	struct pool_worker *w;
	void *task;
	size_t i;
	int error;

	for (i = 0; i < p->nthreads; i++) {
		w = &p->workers[i];
		if (w->task != NULL)
			continue;
		error = fabric_queue_start(p->queue, &w->id, &task);
		if (error == EAGAIN)
			break;
		must(error);
		w->task = task;
		w->done = false;
	}
	must(pthread_cond_broadcast(&p->changed));
}

int
fabric_pool_submit(struct fabric_pool *p, const struct fabric_queue_key *keys,
    size_t nkeys, fabric_pool_operation *run, void *cookie, uint64_t *id)
{
	struct pool_task *task;
	int error;

	if (p == NULL || run == NULL || id == NULL)
		return (EINVAL);
	task = malloc(sizeof(*task));
	if (task == NULL)
		return (ENOMEM);
	task->run = run;
	task->cookie = cookie;
	error = fabric_queue_submit(p->queue, keys, nkeys, task, id);
	if (error != 0) {
		free(task);
		return (error);
	}
	must(pthread_mutex_lock(&p->mutex));
	dispatch(p);
	must(pthread_mutex_unlock(&p->mutex));
	return (0);
}

int
fabric_pool_take(struct fabric_pool *p, uint64_t *id, void **cookie, int *error)
{
	unsigned char bytes[64];
	struct pool_worker *w;
	struct pool_task *task;
	void *value;
	size_t i;
	ssize_t n;
	int result;

	if (p == NULL || id == NULL || cookie == NULL || error == NULL)
		return (EINVAL);
	must(pthread_mutex_lock(&p->mutex));
	/* Drain BEFORE collecting mailboxes, under their writer's lock. A
	 * completion after unlock must leave another readable notification. */
	for (;;) {
		n = read(p->wake[0], bytes, sizeof(bytes));
		if (n > 0 || (n == -1 && errno == EINTR))
			continue;
		if (n == -1 && errno == EAGAIN)
			break;
		abort();
	}
	for (i = 0; i < p->nthreads; i++) {
		w = &p->workers[i];
		if (!w->done)
			continue;
		must(fabric_queue_finish(p->queue, w->id, w->error));
		w->task = NULL;
		w->done = false;
	}
	dispatch(p);
	must(pthread_mutex_unlock(&p->mutex));
	result = fabric_queue_take(p->queue, id, &value, error);
	if (result != 0)
		return (result);
	task = value;
	*cookie = task->cookie;
	free(task);
	return (0);
}

int
fabric_pool_destroy(struct fabric_pool *p)
{
	int error;

	if (p == NULL)
		return (EINVAL);
	error = fabric_queue_destroy(p->queue);
	if (error != 0)
		return (error);
	stop_threads(p, p->nthreads);
	must(close(p->wake[0]));
	must(close(p->wake[1]));
	must(pthread_cond_destroy(&p->changed));
	must(pthread_mutex_destroy(&p->mutex));
	free(p->workers);
	free(p);
	return (0);
}
