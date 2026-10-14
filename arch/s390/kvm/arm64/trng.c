// SPDX-License-Identifier: GPL-2.0

#include <linux/arm-smccc.h>
#include <linux/kvm_host.h>

#include <arm64/kvm_emulate.h>

#include <kvm/arm_hypercalls.h>

#define __INCL_GEN_ARM_FILE
#include "generated/trng.inc"
#undef __INCL_GEN_ARM_FILE
