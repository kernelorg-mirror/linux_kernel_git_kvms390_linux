// SPDX-License-Identifier: GPL-2.0

#include <linux/arm-smccc.h>
#include <linux/kvm_host.h>

#include <arm64/kvm_emulate.h>
#include <arm64/sysreg.h>
#include <arm64/spectre.h>

#include <kvm/arm_hypercalls.h>
#include <kvm/arm_psci.h>

#include "trace.h"

/* arm on s390 KVM does not support/need PTP */
static void kvm_ptp_get_time(struct kvm_vcpu *vcpu, u64 *val) { }

#define KVM_S390_ARM_SMCCC_VENDOR_HYP_FEATURES \
	GENMASK(KVM_REG_ARM_VENDOR_HYP_BIT_FUNC_FEAT, 0)

#define KVM_ARM_SMCCC_STD_FEATURES				\
	GENMASK(KVM_REG_ARM_STD_BMAP_BIT_COUNT - 1, 0)
#define KVM_ARM_SMCCC_STD_HYP_FEATURES				\
	GENMASK(KVM_REG_ARM_STD_HYP_BMAP_BIT_COUNT - 1, 0)
#define KVM_ARM_SMCCC_VENDOR_HYP_FEATURES			\
	KVM_S390_ARM_SMCCC_VENDOR_HYP_FEATURES
#define KVM_ARM_SMCCC_VENDOR_HYP_FEATURES_2			\
	GENMASK(KVM_REG_ARM_VENDOR_HYP_BMAP_2_BIT_COUNT - 1, 0)

#define __INCL_GEN_ARM_FILE
#include "generated/hypercalls.inc"
#undef __INCL_GEN_ARM_FILE
