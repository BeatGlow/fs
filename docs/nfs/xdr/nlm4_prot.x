/*
 * NLM version 4 (program 100021) definitions from RFC 1813 Appendix II
 * Machine extraction from RFC1813; review against the RFC text before use.
 * Copyright (c) IETF Trust and the persons identified as authors.
 */

typedef unsigned hyper uint64;

typedef hyper int64;

typedef unsigned long uint32;

typedef long int32;

enum nlm4_stats {
   NLM4_GRANTED = 0,
   NLM4_DENIED = 1,
   NLM4_DENIED_NOLOCKS = 2,
   NLM4_BLOCKED = 3,
   NLM4_DENIED_GRACE_PERIOD = 4,
   NLM4_DEADLCK = 5,
   NLM4_ROFS = 6,
   NLM4_STALE_FH = 7,
   NLM4_FBIG = 8,
   NLM4_FAILED = 9
};

struct nlm4_holder {
     bool     exclusive;
     int32    svid;
     netobj   oh;
     uint64   l_offset;
     uint64   l_len;
};

struct nlm4_lock {
     string   caller_name<LM_MAXSTRLEN>;
     netobj   fh;
     netobj   oh;
     int32    svid;
     uint64   l_offset;
     uint64   l_len;
};

struct nlm4_share {
     string      caller_name<LM_MAXSTRLEN>;
     netobj      fh;
     netobj      oh;
     fsh4_mode   mode;
     fsh4_access access;
};
