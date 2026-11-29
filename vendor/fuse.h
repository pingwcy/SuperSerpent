/*
   Shim that picks the bundled FUSE headers.

   The vendored headers are copies of libfuse 2.9.9 (fuse29/) and
   3.17.2 (fuse37/). Select with the CMake option -DUSING_LIBFUSE_V3=ON.
   FUSE_USE_VERSION is provided by the build system (compile definition).
*/
#ifdef USING_LIBFUSE_V3
#include "fuse/fuse37/fuse.h"
#else
#include "fuse/fuse29/fuse.h"
#endif
