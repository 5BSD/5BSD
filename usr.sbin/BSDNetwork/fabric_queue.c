/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <stdbool.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include "fabric_queue.h"

enum job_state { VACANT, QUEUED, RUNNING, COMPLETE };
struct queue_job {
	uint64_t id;
	enum job_state state;
	struct fabric_queue_key *keys;
	size_t nkeys;
	void *cookie;
	int error;
};
struct fabric_queue {
	struct queue_job *jobs;
	size_t capacity, key_capacity, count, key_count;
	uint64_t last_id;
};

static bool
same_key(const struct fabric_queue_key *a, const struct fabric_queue_key *b)
{
	return (a->kind == b->kind && memcmp(a->uuid, b->uuid, sizeof(a->uuid)) == 0);
}

int
fabric_queue_create(size_t jobs, size_t keys, struct fabric_queue **out)
{
	struct fabric_queue *q;

	if (out == NULL || jobs == 0 || keys == 0)
		return (EINVAL);
	if (jobs > SIZE_MAX / sizeof(struct queue_job) ||
	    keys > SIZE_MAX / sizeof(struct fabric_queue_key))
		return (EOVERFLOW);
	q = calloc(1, sizeof(*q));
	if (q == NULL)
		return (ENOMEM);
	q->jobs = calloc(jobs, sizeof(*q->jobs));
	if (q->jobs == NULL) {
		free(q);
		return (ENOMEM);
	}
	q->capacity = jobs;
	q->key_capacity = keys;
	*out = q;
	return (0);
}

int
fabric_queue_submit(struct fabric_queue *q, const struct fabric_queue_key *keys,
    size_t nkeys, void *cookie, uint64_t *id)
{
	struct fabric_queue_key *copy;
	struct queue_job *job = NULL;
	size_t i, j;

	if (q == NULL || keys == NULL || id == NULL || nkeys == 0)
		return (EINVAL);
	if (nkeys > q->key_capacity - q->key_count || q->count == q->capacity)
		return (EAGAIN);
	if (q->last_id == UINT64_MAX)
		return (EOVERFLOW);
	for (i = 0; i < nkeys; i++) {
		if (keys[i].kind < FABRIC_QUEUE_NETWORK ||
		    keys[i].kind > FABRIC_QUEUE_REMOTE_GROUP)
			return (EINVAL);
		for (j = 0; j < i; j++)
			if (same_key(&keys[i], &keys[j]))
				return (EINVAL);
	}
	for (i = 0; i < q->capacity; i++)
		if (q->jobs[i].state == VACANT) {
			job = &q->jobs[i];
			break;
		}
	if (job == NULL)
		return (EPROTO);
	copy = malloc(nkeys * sizeof(*copy));
	if (copy == NULL)
		return (ENOMEM);
	memcpy(copy, keys, nkeys * sizeof(*copy));
	job->id = ++q->last_id;
	job->keys = copy;
	job->nkeys = nkeys;
	job->cookie = cookie;
	job->state = QUEUED;
	q->count++;
	q->key_count += nkeys;
	*id = job->id;
	return (0);
}

static bool
conflicts(const struct queue_job *a, const struct queue_job *b)
{
	size_t i, j;

	for (i = 0; i < a->nkeys; i++)
		for (j = 0; j < b->nkeys; j++)
			if (same_key(&a->keys[i], &b->keys[j]))
				return (true);
	return (false);
}

int
fabric_queue_start(struct fabric_queue *q, uint64_t *id, void **cookie)
{
	struct queue_job *job, *earlier, *best = NULL;
	size_t i, j;

	if (q == NULL || id == NULL || cookie == NULL)
		return (EINVAL);
	for (i = 0; i < q->capacity; i++) {
		job = &q->jobs[i];
		if (job->state != QUEUED || (best != NULL && job->id > best->id))
			continue;
		for (j = 0; j < q->capacity; j++) {
			earlier = &q->jobs[j];
			if (earlier->id < job->id &&
			    (earlier->state == QUEUED || earlier->state == RUNNING) &&
			    conflicts(earlier, job))
				break;
		}
		if (j == q->capacity)
			best = job;
	}
	if (best == NULL)
		return (EAGAIN);
	best->state = RUNNING;
	*id = best->id;
	*cookie = best->cookie;
	return (0);
}

int
fabric_queue_finish(struct fabric_queue *q, uint64_t id, int error)
{
	struct queue_job *job;
	size_t i;

	if (q == NULL || id == 0 || error < 0 || error > ELAST)
		return (EINVAL);
	for (i = 0; i < q->capacity; i++) {
		job = &q->jobs[i];
		if (job->state == VACANT || job->id != id)
			continue;
		if (job->state != RUNNING)
			return (EINVAL);
		q->key_count -= job->nkeys;
		free(job->keys);
		job->keys = NULL;
		job->nkeys = 0;
		job->error = error;
		job->state = COMPLETE;
		return (0);
	}
	return (ENOENT);
}

int
fabric_queue_take(struct fabric_queue *q, uint64_t *id, void **cookie, int *error)
{
	struct queue_job *job, *best = NULL;
	size_t i;

	if (q == NULL || id == NULL || cookie == NULL || error == NULL)
		return (EINVAL);
	for (i = 0; i < q->capacity; i++) {
		job = &q->jobs[i];
		if (job->state == COMPLETE && (best == NULL || job->id < best->id))
			best = job;
	}
	if (best == NULL)
		return (EAGAIN);
	*id = best->id;
	*cookie = best->cookie;
	*error = best->error;
	memset(best, 0, sizeof(*best));
	q->count--;
	return (0);
}

int
fabric_queue_destroy(struct fabric_queue *q)
{
	if (q == NULL)
		return (EINVAL);
	if (q->count != 0)
		return (EBUSY);
	free(q->jobs);
	free(q);
	return (0);
}
