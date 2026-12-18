/*
 * Safe C annotations as nothing, for a compiler without -fsafe-c (the plain and
 * ASan builds). -fsafe-c defines __SAFE_C__ and reads safec.h first, so there
 * this header adds nothing.
 */

#ifndef _NGX_SAFE_C_H_INCLUDED_
#define _NGX_SAFE_C_H_INCLUDED_

#ifndef __SAFE_C__

/* Apple's ptrcheck.h defines the bounds annotations as nothing when bounds
   safety is off; fill in any it leaves out. */
#if defined(__has_include)
#if __has_include(<ptrcheck.h>)
#include <ptrcheck.h>
#endif
#endif

#ifndef __single
#define __single
#endif
#ifndef __indexable
#define __indexable
#endif
#ifndef __bidi_indexable
#define __bidi_indexable
#endif
#ifndef __unsafe_indexable
#define __unsafe_indexable
#endif
#ifndef __counted_by
#define __counted_by(N)
#endif
#ifndef __counted_by_or_null
#define __counted_by_or_null(N)
#endif
#ifndef __sized_by
#define __sized_by(N)
#endif
#ifndef __ended_by
#define __ended_by(E)
#endif
#ifndef __null_terminated
#define __null_terminated
#endif
#ifndef __unsafe_forge_single
#define __unsafe_forge_single(T, P) ((T) (P))
#endif
#ifndef __unsafe_forge_null_terminated
#define __unsafe_forge_null_terminated(T, P) ((T) (P))
#endif
#ifndef __unsafe_forge_bidi_indexable
#define __unsafe_forge_bidi_indexable(T, P, S) ((T) (P))
#endif

#define __unsafe
#define _In_pool
#define _In_pool_of(p)
#define _Static
#define _Zeroed
#define _Owned
#define _Unchecked
#define _Noescape
/* _Take moves an owner out of a place and leaves null there */
#define _Take(place)  ({ __typeof__(place) ngx_take_ = (place);               \
                         (place) = NULL; ngx_take_; })

#endif

#endif /* _NGX_SAFE_C_H_INCLUDED_ */
