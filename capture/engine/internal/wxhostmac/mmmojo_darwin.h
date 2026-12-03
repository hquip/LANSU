#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

const char *capx_mmmojo_open(const char *path);
void *capx_mmmojo_create(uintptr_t observer, const char *module);
void capx_mmmojo_append_switch(void *env, const char *name, const char *value);
void capx_mmmojo_start(void *env);
void capx_mmmojo_stop(void *env);
