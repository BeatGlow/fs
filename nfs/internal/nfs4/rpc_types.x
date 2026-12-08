/*
 * RPC definitions that nfs4_2_prot.x refers to but only declares through
 * "%" C passthrough lines. Values and layout are from RFC 5531
 * (docs/nfs/xdr/rpc_prot.x) and RFC 2203.
 */
const AUTH_NONE = 0;
const AUTH_SYS = 1;
const RPCSEC_GSS = 6;

struct authsys_parms {
	unsigned int stamp;
	string machinename<255>;
	unsigned int uid;
	unsigned int gid;
	unsigned int gids<16>;
};
