.text
.p2align 2
.global komodo_hooks_aarch64_entry
.type komodo_hooks_aarch64_entry, %function
komodo_hooks_aarch64_entry:
  sub sp, sp, #384
  stp x0, x1, [sp, #0]
  stp x2, x3, [sp, #16]
  stp x4, x5, [sp, #32]
  stp x6, x7, [sp, #48]
  stp x8, x9, [sp, #64]
  stp x10, x11, [sp, #80]
  stp x12, x13, [sp, #96]
  stp x14, x15, [sp, #112]
  stp x16, x17, [sp, #128]
  str x18, [sp, #144]
  str x30, [sp, #152]
  mrs x9, nzcv
  str x9, [sp, #160]
  add x9, sp, #384
  str x9, [sp, #168]
  stp q0, q1, [sp, #176]
  stp q2, q3, [sp, #208]
  stp q4, q5, [sp, #240]
  stp q6, q7, [sp, #272]
  ldp x10, x11, [x9, #0]
  stp x10, x11, [sp, #304]
  ldp x10, x11, [x9, #16]
  stp x10, x11, [sp, #320]
  ldp x10, x11, [x9, #32]
  stp x10, x11, [sp, #336]
  ldp x10, x11, [x9, #48]
  stp x10, x11, [sp, #352]
  mov x0, x17
  mov x1, sp
  bl komodo_hooks_dispatch_aarch64
  mov x16, x0
  ldp q6, q7, [sp, #272]
  ldp q4, q5, [sp, #240]
  ldp q2, q3, [sp, #208]
  ldp q0, q1, [sp, #176]
  ldr x9, [sp, #160]
  msr nzcv, x9
  ldr x30, [sp, #152]
  ldr x18, [sp, #144]
  ldp x14, x15, [sp, #112]
  ldp x12, x13, [sp, #96]
  ldp x10, x11, [sp, #80]
  ldp x8, x9, [sp, #64]
  ldp x6, x7, [sp, #48]
  ldp x4, x5, [sp, #32]
  ldp x2, x3, [sp, #16]
  ldp x0, x1, [sp, #0]
  add sp, sp, #384
  br x16
.size komodo_hooks_aarch64_entry, .-komodo_hooks_aarch64_entry
