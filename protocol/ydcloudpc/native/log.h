#ifndef YD_SPICE_CODEC_LOG_H
#define YD_SPICE_CODEC_LOG_H
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <spice/macros.h>

#define G_UNLIKELY(x) (x)
#define GUINT32_TO_LE(x) (x)
#define GUINT32_FROM_LE(x) (x)
#define spice_assert(x) do { if (!(x)) abort(); } while (0)
#define spice_extra_assert(x) do { if (!(x)) abort(); } while (0)
#define spice_return_if_fail(x) do { if (!(x)) abort(); } while (0)
#define spice_warn_if_reached() do { } while (0)

#endif
