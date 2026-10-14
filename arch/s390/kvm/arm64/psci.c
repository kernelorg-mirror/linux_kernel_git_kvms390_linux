// SPDX-License-Identifier: GPL-2.0

#include <linux/arm-smccc.h>
#include <linux/preempt.h>
#include <linux/kvm_host.h>
#include <linux/uaccess.h>
#include <linux/wait.h>

#include <arm64/kvm_emulate.h>
#include <arm64/cputype.h>
#include <arm64/sysreg.h>

#include <kvm/arm_psci.h>
#include <kvm/arm_hypercalls.h>

#include "trace.h"

#define __INCL_GEN_ARM_FILE
#include "generated/psci.inc"
#undef __INCL_GEN_ARM_FILE
