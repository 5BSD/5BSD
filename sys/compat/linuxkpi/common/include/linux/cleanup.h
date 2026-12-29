/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2024-2026 The FreeBSD Foundation
 *
 * This software was developed by Björn Zeeb under sponsorship from
 * the FreeBSD Foundation.
 */

#ifndef	_LINUXKPI_LINUX_CLEANUP_H
#define	_LINUXKPI_LINUX_CLEANUP_H

#include <linux/err.h>
#include <linux/compiler.h>

#define	LKPI_CLASS_NAME(_name, _s)					\
    __CONCAT(__CONCAT(class_, _name), _s)

#define	__cleanup(_f)		__attribute__((__cleanup__(_f)))

/*
 * On Linux, the following macro is called `DEFINE_CLASS()`. However it
 * conflicts with FreeBSD's macro defined in <sys/kobj.h>.
 *
 * Note: "_T" are special as they are exposed into common code for
 * statements.  Extra care should be taken when changing the code.
 *
 * The two functions are __maybe_unused: a .c file may define a class only
 * as the base of a conditional class and never construct it directly.
 */
#define	LINUXKPI_DEFINE_CLASS(_name, _type, _exit, _init, _init_args...)\
    typedef _type LKPI_CLASS_NAME(_name, _t);				\
									\
    static inline __maybe_unused _type					\
    LKPI_CLASS_NAME(_name, _constructor)(_init_args)			\
    {									\
	_type v = _init;						\
	return (v);							\
    }									\
									\
    static inline __maybe_unused void					\
    LKPI_CLASS_NAME(_name, _destructor)(_type *p)			\
    {									\
	_type _T = *p;							\
	_exit;								\
    }

#define	CLASS(_name, _var)						\
    LKPI_CLASS_NAME(_name, _t) _var					\
	__cleanup(LKPI_CLASS_NAME(_name, _destructor)) =		\
	LKPI_CLASS_NAME(_name, _constructor)

/*
 * Note: "_T" are special as they are exposed into common code for
 * statements.  Extra care should be taken when changing the code.
 */
#define	DEFINE_GUARD(_name, _type, _lock, _unlock)			\
    LINUXKPI_DEFINE_CLASS(_name, _type, _unlock, ({ _lock; _T; }), _type _T) \
    _DEFINE_CLEANUP_IS_CONDITIONAL(_name, false);			\
    _DEFINE_GUARD_LOCK_PTR(_name, _T)

/*
 * A conditional guard class "_n##_suffix" on top of the DEFINE_GUARD()
 * class "_n", whose type is a pointer.  "_lock" is the acquisition; its
 * value is available to "_cond" as _RET, and the lock is held when
 * "_cond" is true.  Without "_cond" a non-zero result means success (the
 * try-lock convention).
 *
 * A guard that failed to acquire holds an error pointer and never a
 * valid or NULL one: the negative errno "_lock" returned, or -EBUSY when
 * it returned none (a failed try-lock answers 0).  Its destructor does
 * nothing, its lock pointer reads NULL, and ACQUIRE_ERR() reports the
 * errno.
 */
#define	__DEFINE_GUARD_COND(_n, _suffix, _lock, _cond)			\
    typedef LKPI_CLASS_NAME(_n, _t)					\
	LKPI_CLASS_NAME(__CONCAT(_n, _suffix), _t);			\
									\
    _DEFINE_CLEANUP_IS_CONDITIONAL(__CONCAT(_n, _suffix), true);	\
									\
    static inline __maybe_unused void					\
    LKPI_CLASS_NAME(__CONCAT(_n, _suffix), _destructor)(		\
	LKPI_CLASS_NAME(__CONCAT(_n, _suffix), _t) *_p)			\
    {									\
	if (!IS_ERR_OR_NULL(*_p))					\
		LKPI_CLASS_NAME(_n, _destructor)(_p);			\
    }									\
									\
    static inline __maybe_unused void *					\
    LKPI_CLASS_NAME(__CONCAT(_n, _suffix), _lock_ptr)(			\
	LKPI_CLASS_NAME(__CONCAT(_n, _suffix), _t) *_p)			\
    {									\
	return (IS_ERR_OR_NULL(*_p) ? NULL : (void *)(uintptr_t)*_p);	\
    }									\
									\
    static inline __maybe_unused int					\
    LKPI_CLASS_NAME(__CONCAT(_n, _suffix), _lock_err)(			\
	LKPI_CLASS_NAME(__CONCAT(_n, _suffix), _t) *_p)			\
    {									\
	if (IS_ERR(*_p))						\
		return (PTR_ERR(*_p));					\
	return (*_p == NULL ? -EBUSY : 0);				\
    }									\
									\
    static inline __maybe_unused					\
    LKPI_CLASS_NAME(__CONCAT(_n, _suffix), _t)				\
    LKPI_CLASS_NAME(__CONCAT(_n, _suffix), _constructor)(		\
	LKPI_CLASS_NAME(_n, _t) _T)					\
    {									\
	long _RET = (long)(_lock);					\
									\
	if (!(_cond))							\
		_T = ERR_PTR(IS_ERR_VALUE(_RET) ? _RET : -EBUSY);	\
	return (_T);							\
    }

#define	__DEFINE_GUARD_COND_3(_n, _suffix, _lock)			\
    __DEFINE_GUARD_COND(_n, _suffix, _lock, _RET)
#define	__DEFINE_GUARD_COND_4(_n, _suffix, _lock, _cond)		\
    __DEFINE_GUARD_COND(_n, _suffix, _lock, _cond)
#define	__DEFINE_GUARD_COND_SEL(_1, _2, _3, _4, _macro, ...)	_macro
#define	DEFINE_GUARD_COND(...)						\
    __DEFINE_GUARD_COND_SEL(__VA_ARGS__, __DEFINE_GUARD_COND_4,		\
	__DEFINE_GUARD_COND_3)(__VA_ARGS__)

/* We need to keep these calls unique. */
#define	guard(_name)							\
    CLASS(_name, __UNIQUE_ID(guard))

/*
 * ACQUIRE() declares a guard of a conditional class; ACQUIRE_ERR() takes
 * the address of that guard and answers 0 when the lock is held and a
 * negative errno when it is not.
 */
#define	ACQUIRE(_name, _var)						\
    CLASS(_name, _var)

#define	ACQUIRE_ERR(_name, _var)					\
    LKPI_CLASS_NAME(_name, _lock_err)(_var)

#define	DEFINE_FREE(_name, _type, _f)					\
    static inline void							\
    __free_ ## _name(void *p)						\
    {									\
	_type _T;							\
									\
	_T = *(_type *)p;						\
	_f;								\
    }

#define	__free(_name)		__cleanup(__free_##_name)

/*
 * Our initial version go broken up.  Some simplifications like using
 * "bool" for the lock had to be changed to a more general type.
 * _T is still special and, like other bits, may not always be used,
 * so tag with __unused (or better the LinuxKPI __maybe_unused).
 */
#define	_DEFINE_LOCK_GUARD_0(_name, _lock)				\
    static inline LKPI_CLASS_NAME(_name, _t)				\
    LKPI_CLASS_NAME(_name, _constructor)(void)				\
    {									\
	LKPI_CLASS_NAME(_name, _t) _tmp;				\
	LKPI_CLASS_NAME(_name, _t) *_T __maybe_unused;			\
									\
	_tmp.lock = (void *)1;						\
	_T = &_tmp;							\
	_lock;								\
	return (_tmp);							\
    }

#define	_DEFINE_LOCK_GUARD_1(_name, _type, _lock)			\
    static inline LKPI_CLASS_NAME(_name, _t)				\
    LKPI_CLASS_NAME(_name, _constructor)(_type *l)			\
    {									\
	LKPI_CLASS_NAME(_name, _t) _tmp;				\
	LKPI_CLASS_NAME(_name, _t) *_T __maybe_unused;			\
									\
	_tmp.lock = l;							\
	_T = &_tmp;							\
	_lock;								\
	return (_tmp);							\
    }

#define	_GUARD_IS_ERR(_v)						\
    ({									\
	uintptr_t x = (uintptr_t)(void *)(_v);				\
	IS_ERR_VALUE(x);						\
    })

#define	__is_cond_ptr(_name)						\
    LKPI_CLASS_NAME(_name, _is_cond)
#define	__guard_ptr(_name)						\
    LKPI_CLASS_NAME(_name, _lock_ptr)

#define	_DEFINE_CLEANUP_IS_CONDITIONAL(_name, _b)			\
    static const bool LKPI_CLASS_NAME(_name, _is_cond) __maybe_unused = _b

#define	_DEFINE_GUARD_LOCK_PTR(_name, _lp)				\
    static inline __maybe_unused void *					\
    LKPI_CLASS_NAME(_name, _lock_ptr)(LKPI_CLASS_NAME(_name, _t) *_T)	\
    {									\
	void *_p;							\
									\
	_p = (void *)(uintptr_t)*(_lp);					\
	if (IS_ERR(_p))							\
		_p = NULL;						\
	return (_p);							\
    }									\
									\
    static inline __maybe_unused int					\
    LKPI_CLASS_NAME(_name, _lock_err)(LKPI_CLASS_NAME(_name, _t) *_T)	\
    {									\
	long _e;							\
									\
	_e = (long)(uintptr_t)*(_lp);					\
	return (IS_ERR_VALUE(_e) ? (int)_e : 0);			\
    }

#define	_DEFINE_UNLOCK_GUARD(_name, _type, _unlock, ...)		\
    typedef struct {							\
	_type *lock;							\
	__VA_ARGS__;							\
    } LKPI_CLASS_NAME(_name, _t);	    				\
									\
    static inline void							\
    LKPI_CLASS_NAME(_name, _destructor)(LKPI_CLASS_NAME(_name, _t) *_T)	\
    {									\
	if (!_GUARD_IS_ERR(_T->lock)) {					\
	    _unlock;							\
	}								\
    }									\
									\
    _DEFINE_GUARD_LOCK_PTR(_name, &_T->lock)

#define	DEFINE_LOCK_GUARD_0(_name, _lock, _unlock, ...)			\
    _DEFINE_CLEANUP_IS_CONDITIONAL(_name, false);			\
    _DEFINE_UNLOCK_GUARD(_name, void, _unlock, __VA_ARGS__)		\
    _DEFINE_LOCK_GUARD_0(_name, _lock)

/* This allows the type to be set. */
#define	DEFINE_LOCK_GUARD_1(_name, _type, _lock, _unlock, ...)		\
    _DEFINE_CLEANUP_IS_CONDITIONAL(_name, false);			\
    _DEFINE_UNLOCK_GUARD(_name, _type, _unlock, __VA_ARGS__)		\
    _DEFINE_LOCK_GUARD_1(_name, _type, _lock)

/*
 * The body runs once with the lock held.  For a conditional class
 * (DEFINE_GUARD_COND()) that failed to acquire, the body is skipped;
 * a guard of any other class always holds its lock.
 */
#define	_scoped_guard(_name, _l, ...)					\
    for (CLASS(_name, _scoped)(__VA_ARGS__);				\
	__guard_ptr(_name)(&_scoped) != NULL || !__is_cond_ptr(_name);	\
	({ goto _l; }))							\
		if (0) {						\
_l:									\
			break;						\
		} else

#define	scoped_guard(_name, ...)					\
    _scoped_guard(_name, __UNIQUE_ID(label), ##__VA_ARGS__)

/*
 * As scoped_guard(), for a conditional class: when the acquisition fails
 * the statement "_fail" runs in place of the body (it normally leaves the
 * function or the enclosing loop; if it falls through, execution goes on
 * after the body).
 *
 * Two loops that each run once, sharing the flag "_once".  The outer one
 * only declares the flag.  The inner one holds the guard, which is
 * released when that loop is left by any road: the end of the body or of
 * "_fail", or a break or continue in either, all of which end both loops.
 */
#define	_scoped_cond_guard(_name, _fail, _once, ...)			\
    for (bool _once = true; _once; _once = false)			\
	for (CLASS(_name, _scoped)(__VA_ARGS__); _once; _once = false)	\
		if (__guard_ptr(_name)(&_scoped) == NULL) {		\
			_fail;						\
		} else

#define	scoped_cond_guard(_name, _fail, ...)				\
    _scoped_cond_guard(_name, _fail, __UNIQUE_ID(once), ##__VA_ARGS__)

/*
 * Take the pointer out of a variable that has a __free() cleanup: the
 * value of the expression is the pointer, and the variable is left NULL
 * so that the cleanup frees nothing.
 */
#define	no_free_ptr(_p)							\
({									\
	__typeof(_p) __lkpi_nfp = (_p);					\
									\
	(_p) = NULL;							\
	__lkpi_nfp;							\
})

#endif	/* _LINUXKPI_LINUX_CLEANUP_H */
