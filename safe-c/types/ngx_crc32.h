/* The mp4 module uses nothing from ngx_crc32.h. Its inline functions index a table declared
   without a length, and Safe C checks that index even in a -isystem header (a compiler bug,
   see PORT.md), so this file stands in for the header and leaves it out. */
#pragma clang safe_c types
#define _NGX_CRC32_H_INCLUDED_
