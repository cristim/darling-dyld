// Common stub of the DARLING_DYLD_TRACE_GOT_MISSES thunks (see DarlingGotTrace.cpp). Entered by `br` from a thunk with
// x16 = the TraceInfo (+0 original target, +24 the count of calls still to log); x17 is free. Every other register is the caller's.
#if defined(__aarch64__) || defined(__arm64__)

#ifdef __APPLE__
#define SYM(x) _##x
#else
#define SYM(x) x
#endif

	.text
	.align 4
	.globl SYM(darling_got_trace_stub)
SYM(darling_got_trace_stub):
	ldr	w17, [x16, #24]
	cbz	w17, 1f
	// 224 bytes: fp/lr 0, x0-x7 16, x8/x16 80, q0-q7 96
	sub	sp, sp, #224
	stp	x29, x30, [sp, #0]
	stp	x0, x1, [sp, #16]
	stp	x2, x3, [sp, #32]
	stp	x4, x5, [sp, #48]
	stp	x6, x7, [sp, #64]
	stp	x8, x16, [sp, #80]
	stp	q0, q1, [sp, #96]
	stp	q2, q3, [sp, #128]
	stp	q4, q5, [sp, #160]
	stp	q6, q7, [sp, #192]
	mov	x29, sp
	mov	x0, x16
	mov	x1, x30
	add	x2, sp, #16
	bl	SYM(darling_got_trace_log)
	ldp	q6, q7, [sp, #192]
	ldp	q4, q5, [sp, #160]
	ldp	q2, q3, [sp, #128]
	ldp	q0, q1, [sp, #96]
	ldp	x8, x16, [sp, #80]
	ldp	x6, x7, [sp, #64]
	ldp	x4, x5, [sp, #48]
	ldp	x2, x3, [sp, #32]
	ldp	x0, x1, [sp, #16]
	ldp	x29, x30, [sp, #0]
	add	sp, sp, #224
1:
	ldr	x16, [x16]
	br	x16

#endif
