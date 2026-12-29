# sel4bench tree edits for opbench

1. `projects/sel4bench/apps/sel4bench/CMakeLists.txt`
   - `add_subdirectory(../opbench opbench)` next to the other apps
   - add `sel4benchopbench_Config` to `target_link_libraries(sel4benchapp ...)`
2. `projects/sel4bench/apps/sel4bench/src/benchmark.h`
   - `#include <sel4benchopbench/gen_config.h>`
   - `benchmark_t *opbench_benchmark_new(void);`
3. `projects/sel4bench/apps/sel4bench/src/main.c`
   - add `opbench_benchmark_new(),` to the benchmarks[] list
4. `projects/sel4bench/settings.cmake`
   - map `OPBENCH` to `set(AppOpBench ON/OFF CACHE BOOL "" FORCE)`
5. `projects/sel4bench/easy-settings.cmake`
   - `set(OPBENCH OFF CACHE BOOL "...")`
