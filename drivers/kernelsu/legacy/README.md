# legacy

Unreferenced code kept from earlier downstream merges. Nothing in this
directory is compiled or included by `core/init.c`; git history has the
full context if any of it is ever needed again.

- `kp_ksud.c` — kretprobe-based `newfstat`/`fstat64` and `sys_reboot`
  experiment (superseded by the syscall/LSM hooks in `hook/`).
- `ksu_getpriority.h` — `getpriority` bitmap filter experiment.
- `module_blacklist.h`, `module_blacklist_kallsyms.h` — two older module
  blacklist implementations; `feature/module_blacklist.[ch]` is the
  supported one.
