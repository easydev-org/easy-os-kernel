#
# Copyright 2026, easyos benchmark parity (opbench).
#
# SPDX-License-Identifier: BSD-2-Clause
#

cmake_minimum_required(VERSION 3.16.0)

project(opbench C)

set(configure_string "")
config_option(
    AppOpBench
    APP_OPBENCH
    "Application to benchmark seL4 kernel operations (creation, finalise, VSpace teardown, invocation)."
    DEFAULT
    OFF
    DEPENDS
    "DefaultBenchDeps"
)
add_config_library(sel4benchopbench "${configure_string}")

file(GLOB deps src/*.c)
list(SORT deps)
add_executable(opbench EXCLUDE_FROM_ALL ${deps})
target_link_libraries(
    opbench
    sel4_autoconf
    sel4benchopbench_Config
    sel4
    sel4benchsupport
    sel4muslcsys
)

if(AppOpBench)
    set_property(GLOBAL APPEND PROPERTY sel4benchapps_property "$<TARGET_FILE:opbench>")
endif()

general_regs_only(opbench)
