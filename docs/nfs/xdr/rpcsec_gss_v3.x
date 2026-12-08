 /*
  * Copyright (c) 2016 IETF Trust and the persons
  * identified as the authors.  All rights reserved.
  *
  * The authors of the code are identified in RFC 2203,
  * RFC 5403, and RFC 7861.
  *
  * Redistribution and use in source and binary forms,
  * with or without modification, are permitted
  * provided that the following conditions are met:
  *
  * o Redistributions of source code must retain the above
  *   copyright notice, this list of conditions and the
  *   following disclaimer.
  *
  * o Redistributions in binary form must reproduce the
  *   above copyright notice, this list of
  *   conditions and the following disclaimer in
  *   the documentation and/or other materials
  *   provided with the distribution.
  *
  * o Neither the name of Internet Society, IETF or IETF
  *   Trust, nor the names of specific contributors, may be
  *   used to endorse or promote products derived from this
  *   software without specific prior written permission.
  *
  *   THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS
  *   AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED
  *   WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
  *   IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
  *   FOR A PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO
  *   EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
  *   LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
  *   EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
  *   NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
  *   SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
  *   INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
  *   LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
  *   OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
  *   IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF
  *   ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
  */

 /*
  * This code was derived from RFC 2203, RFC 5403,
  * and RFC 7861.  Please reproduce this note if possible.
  */

 enum rpc_gss_service_t {
         /* Note: The enumerated value for 0 is reserved. */
         rpc_gss_svc_none         = 1,
         rpc_gss_svc_integrity    = 2,
         rpc_gss_svc_privacy      = 3,
         rpc_gss_svc_channel_prot = 4
 };

 enum rpc_gss_proc_t {
          RPCSEC_GSS_DATA          = 0,
          RPCSEC_GSS_INIT          = 1,
          RPCSEC_GSS_CONTINUE_INIT = 2,
          RPCSEC_GSS_DESTROY       = 3,
          RPCSEC_GSS_BIND_CHANNEL  = 4, /* Not used */
          RPCSEC_GSS_CREATE        = 5, /* New */
          RPCSEC_GSS_LIST          = 6  /* New */
 };

 struct rpc_gss_cred_vers_1_t {
         rpc_gss_proc_t    gss_proc; /* Control procedure */
         unsigned int      seq_num;  /* Sequence number */
         rpc_gss_service_t service;  /* Service used */
         opaque            handle<>; /* Context handle */
 };

 const RPCSEC_GSS_VERS_1 = 1;
 const RPCSEC_GSS_VERS_2 = 2;
 const RPCSEC_GSS_VERS_3 = 3; /* New */

 union rpc_gss_cred_t switch (unsigned int rgc_version) {
 case RPCSEC_GSS_VERS_1:
 case RPCSEC_GSS_VERS_2:
 case RPCSEC_GSS_VERS_3: /* New */
         rpc_gss_cred_vers_1_t rgc_cred_v1;
 };

 struct rgss3_create_args {
         rgss3_gss_mp_auth    *rca_mp_auth;
         rgss3_chan_binding   *rca_chan_bind_mic;
         rgss3_assertion_u    rca_assertions<>;
 };

 struct rgss3_create_res {
         opaque               rcr_handle<>;
         rgss3_gss_mp_auth    *rcr_mp_auth;
         rgss3_chan_binding   *rcr_chan_bind_mic;
         rgss3_assertion_u    rcr_assertions<>;
 };

 enum rgss3_assertion_type {
         LABEL = 0,
         PRIVS = 1
 };

 union rgss3_assertion_u
       switch (rgss3_assertion_type atype) {
 case LABEL:
         rgss3_label  rau_label;
 case PRIVS:
         rgss3_privs  rau_privs;
 default:
         opaque       rau_ext<>;
 };


 struct rgss3_gss_mp_auth {
         opaque          rgmp_handle<>; /* Inner handle */
         opaque          rgmp_rpcheader_mic<>;
 };


 typedef opaque rgss3_chan_binding<>;

 struct rgss3_label {
         rgss3_lfs       rl_lfs;
         opaque          rl_label<>;
 };

 struct rgss3_lfs {
         unsigned int rlf_lfs_id;
         unsigned int rlf_pi_id;
 };


 typedef opaque utf8string<>;   /* UTF-8 encoding */
 typedef utf8string utf8str_cs; /* Case-sensitive UTF-8 */

 struct rgss3_privs {
         utf8str_cs      rp_name<>;
         opaque          rp_privilege<>;
 };
 enum rgss3_list_item {
         LABEL = 0,
         PRIVS = 1
 };

 struct rgss3_list_args {
         rgss3_list_item      rla_list_what<>;
 };

 union rgss3_list_item_u
       switch (rgss3_list_item itype) {
 case LABEL:
         rgss3_label          rli_labels<>;
 case PRIVS:
         rgss3_privs          rli_privs<>;
 default:
         opaque               rli_ext<>;
 };

 typedef rgss3_list_item_u rgss3_list_res<>;

