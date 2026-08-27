// SPDX-License-Identifier: GPL-2.0

#include <linux/hrtimer.h>
#include <linux/kvm_host.h>
#include <linux/units.h>

#include <clocksource/arm_arch_timer.h>
#include <arm64/kvm_emulate.h>
#include <arm64/kvm_nested.h>

#include <kvm/arm_arch_timer.h>

#include <asm/timex.h>

#include "qaaf.h"

static bool kvm_timer_enabled(struct arch_timer_context *timer_ctx);
static bool kvm_timer_pending(struct arch_timer_context *timer_ctx);
static u64 kvm_counter_compute_delta(struct arch_timer_context *timer_ctx, u64 val);
static bool vcpu_has_wfit_active(struct kvm_vcpu *vcpu);

#define __INCL_GEN_ARM_FILE
#include "generated/arch_timer.inc"
#undef __INCL_GEN_ARM_FILE

/*
 * This code assumes CNTRFRQ_EL0 == 1GHz and will break if not the case.
 * A check during vcpu_create triggering a WARN_ONCE is done.
 */

/* Clamp the delta: >2^63 ns overflows ktime_t and livelocks the bg hrtimer */
#define COUNTER_DELTA_MAX (1ULL << 42)

u32 timer_get_ctl(struct arch_timer_context *ctxt)
{
	struct kvm_vcpu *vcpu = timer_context_to_vcpu(ctxt);

	switch (arch_timer_ctx_index(ctxt)) {
	case TIMER_VTIMER:
		return vcpu_read_sys_reg(vcpu, CNTV_CTL_EL0);
	case TIMER_PTIMER:
		return vcpu_read_sys_reg(vcpu, CNTP_CTL_EL0);
	default:
		WARN_ON(1);
		return 0;
	}
}

static void timer_set_ctl(struct arch_timer_context *ctxt, u32 ctl)
{
	struct kvm_vcpu *vcpu = timer_context_to_vcpu(ctxt);

	switch (arch_timer_ctx_index(ctxt)) {
	case TIMER_VTIMER:
		vcpu_write_sys_reg(vcpu, ctl, CNTV_CTL_EL0);
		break;
	case TIMER_PTIMER:
		vcpu_write_sys_reg(vcpu, ctl, CNTP_CTL_EL0);
		break;
	default:
		WARN_ON(1);
	}
}

u64 timer_get_cval(struct arch_timer_context *ctxt)
{
	struct kvm_vcpu *vcpu = timer_context_to_vcpu(ctxt);

	switch (arch_timer_ctx_index(ctxt)) {
	case TIMER_VTIMER:
		return vcpu_read_sys_reg(vcpu, CNTV_CVAL_EL0);
	case TIMER_PTIMER:
		return vcpu_read_sys_reg(vcpu, CNTP_CVAL_EL0);
	default:
		WARN_ON(1);
		return 0;
	}
}

static bool vcpu_has_wfit_active(struct kvm_vcpu *vcpu)
{
	return vcpu_get_flag(vcpu, IN_WFIT);
}

static u64 kvm_counter_compute_delta(struct arch_timer_context *timer_ctx, u64 val)
{
	struct kvm_vcpu *vcpu = timer_context_to_vcpu(timer_ctx);
	u64 now = ptff_qagpt(vcpu->arch.sae_block.gpto);

	/*
	 * Bound the delta to a sane value. KVM/arm64 gets an equivalent bound
	 * from cyclecounter_cyc2ns() scaled math.
	 */
	if (now < val)
		return min(val - now, COUNTER_DELTA_MAX);

	return 0;
}

static bool kvm_timer_enabled(struct arch_timer_context *timer_ctx)
{
	return timer_ctx &&
	       ((timer_get_ctl(timer_ctx) &
		 (ARCH_TIMER_CTRL_IT_MASK | ARCH_TIMER_CTRL_ENABLE)) ==
		ARCH_TIMER_CTRL_ENABLE);
}

static bool kvm_timer_pending(struct arch_timer_context *timer_ctx)
{
	if (!kvm_timer_enabled(timer_ctx))
		return false;

	if (timer_get_ctl(timer_ctx) & ARCH_TIMER_CTRL_IT_STAT)
		return true;

	return !kvm_counter_compute_delta(timer_ctx, timer_get_cval(timer_ctx));
}

static enum hrtimer_restart kvm_bg_timer_expire(struct hrtimer *hrt)
{
	struct arch_timer_cpu *timer;
	struct kvm_vcpu *vcpu;
	u64 ns;

	timer = container_of(hrt, struct arch_timer_cpu, bg_timer);
	vcpu = container_of(timer, struct kvm_vcpu, arch.timer_cpu);

	/*
	 * Check that the timer has really expired from the guest's
	 * PoV (NTP on the host may have forced it to expire
	 * early). If we should have slept longer, restart it.
	 */
	ns = kvm_timer_earliest_exp(vcpu);
	if (unlikely(ns)) {
		hrtimer_forward_now(hrt, ns_to_ktime(ns));
		return HRTIMER_RESTART;
	}

	kvm_vcpu_wake_up(vcpu);

	return HRTIMER_NORESTART;
}

/*
 * Schedule the background timer before calling kvm_vcpu_halt, so that this
 * thread is removed from its waitqueue and made runnable when there's a timer
 * interrupt to handle or when a WFxT times out.
 */
static void kvm_timer_blocking(struct kvm_vcpu *vcpu)
{
	struct arch_timer_cpu *timer = vcpu_timer(vcpu);

	/*
	 * If no timers are capable of raising interrupts (disabled or
	 * masked), then there's no more work for us to do.
	 */
	if (!kvm_timer_enabled(vcpu_vtimer(vcpu)) &&
	    !kvm_timer_enabled(vcpu_ptimer(vcpu)) &&
	    !vcpu_has_wfit_active(vcpu))
		return;

	/*
	 * At least one guest timer will expire or a WFxT will time out.
	 * Schedule a background timer.
	 * Set the earliest expiration time among the guest timers.
	 */
	soft_timer_start(&timer->bg_timer, kvm_timer_earliest_exp(vcpu));
}

void kvm_timer_vcpu_load(struct kvm_vcpu *vcpu)
{
	struct arch_timer_context *ctxt;

	kvm_timer_unblocking(vcpu);

	vcpu->arch.sae_block.gpto = vcpu->kvm->arch.epd;

	for (int timerid = 0; timerid < nr_timers(vcpu); timerid++) {
		ctxt = vcpu_get_timer(vcpu, timerid);
		ctxt->loaded = true;
	}
}

void kvm_timer_vcpu_put(struct kvm_vcpu *vcpu)
{
	struct arch_timer_context *ctxt;

	for (int timerid = 0; timerid < nr_timers(vcpu); timerid++) {
		ctxt = vcpu_get_timer(vcpu, timerid);
		ctxt->loaded = false;
	}

	if (kvm_vcpu_is_blocking(vcpu))
		kvm_timer_blocking(vcpu);
}

static void timer_context_init(struct kvm_vcpu *vcpu, int timerid)
{
	struct arch_timer_context *ctxt = vcpu_get_timer(vcpu, timerid);

	ctxt->timer_id = timerid;
}

void kvm_timer_vcpu_init(struct kvm_vcpu *vcpu)
{
	u64 cntfrq_el0 = kvm_qaaf_read_ftr_reg(SYS_CNTFRQ_EL0);
	struct arch_timer_cpu *timer = vcpu_timer(vcpu);

	cntfrq_el0 = kvm_qaaf_read_ftr_reg(SYS_CNTFRQ_EL0);
	if (cntfrq_el0 != HZ_PER_GHZ)
		pr_warn_once(
			"CNTFRQ_EL0 is %llu Hz. KVM expects 1GHz. Wakeups may arrive early or late.",
			cntfrq_el0);

	for (int timerid = 0; timerid < nr_timers(vcpu); timerid++)
		timer_context_init(vcpu, timerid);

	hrtimer_setup(&timer->bg_timer, kvm_bg_timer_expire, CLOCK_MONOTONIC,
		      HRTIMER_MODE_ABS_HARD);
}

void kvm_timer_vcpu_reset(struct kvm_vcpu *vcpu)
{
	timer_set_ctl(vcpu_vtimer(vcpu), 0);
	timer_set_ctl(vcpu_ptimer(vcpu), 0);
}
