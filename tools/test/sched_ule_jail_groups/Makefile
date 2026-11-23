# Native, unprivileged actual-source scheduler-core regression. No kernel calls.
PYTHON?= python3.12
CC?= cc
CFLAGS+= -O2 -std=gnu11 -Wall -Wextra -Werror -Wno-unused-function
SRCTOP?= ${.CURDIR}/../../..
all: core-test core-ubsan

generated-core.c: ${.CURDIR}/prepare-core.py ${.CURDIR}/core-body.c ${SRCTOP}/sys/kern/sched_ule.c ${SRCTOP}/sys/kern/sched_ule_group.h
	${PYTHON} ${.CURDIR}/prepare-core.py ${.TARGET}
core-test: generated-core.c
	${CC} ${CFLAGS} ${.ALLSRC} -o ${.TARGET}
core-ubsan: generated-core.c
	${CC} ${CFLAGS} -fsanitize=undefined -fno-sanitize-recover=all ${.ALLSRC} -o ${.TARGET}
test: all
	./core-test
	./core-ubsan
clean:
	rm -f generated-core.c generated-core.inputs.json core-test core-ubsan
