package nfstest

import "github.com/BeatGlow/fs/nfs/internal/nfs4"

// failResop builds the result of op that carries only status, the shape of
// every failed operation. It reports false for an opcode that has no result
// arm.
func failResop(op nfs4.NfsOpnum4, status nfs4.Nfsstat4) (nfs4.NfsResop4, bool) {
	switch op {
	case nfs4.OP_ACCESS:
		return nfs4.NfsResop4{Resop: op, Opaccess: &nfs4.ACCESS4res{Status: status}}, true
	case nfs4.OP_CLOSE:
		return nfs4.NfsResop4{Resop: op, Opclose: &nfs4.CLOSE4res{Status: status}}, true
	case nfs4.OP_COMMIT:
		return nfs4.NfsResop4{Resop: op, Opcommit: &nfs4.COMMIT4res{Status: status}}, true
	case nfs4.OP_CREATE:
		return nfs4.NfsResop4{Resop: op, Opcreate: &nfs4.CREATE4res{Status: status}}, true
	case nfs4.OP_DELEGPURGE:
		return nfs4.NfsResop4{Resop: op, Opdelegpurge: &nfs4.DELEGPURGE4res{Status: status}}, true
	case nfs4.OP_DELEGRETURN:
		return nfs4.NfsResop4{Resop: op, Opdelegreturn: &nfs4.DELEGRETURN4res{Status: status}}, true
	case nfs4.OP_GETATTR:
		return nfs4.NfsResop4{Resop: op, Opgetattr: &nfs4.GETATTR4res{Status: status}}, true
	case nfs4.OP_GETFH:
		return nfs4.NfsResop4{Resop: op, Opgetfh: &nfs4.GETFH4res{Status: status}}, true
	case nfs4.OP_LINK:
		return nfs4.NfsResop4{Resop: op, Oplink: &nfs4.LINK4res{Status: status}}, true
	case nfs4.OP_LOCK:
		return nfs4.NfsResop4{Resop: op, Oplock: &nfs4.LOCK4res{Status: status}}, true
	case nfs4.OP_LOCKT:
		return nfs4.NfsResop4{Resop: op, Oplockt: &nfs4.LOCKT4res{Status: status}}, true
	case nfs4.OP_LOCKU:
		return nfs4.NfsResop4{Resop: op, Oplocku: &nfs4.LOCKU4res{Status: status}}, true
	case nfs4.OP_LOOKUP:
		return nfs4.NfsResop4{Resop: op, Oplookup: &nfs4.LOOKUP4res{Status: status}}, true
	case nfs4.OP_LOOKUPP:
		return nfs4.NfsResop4{Resop: op, Oplookupp: &nfs4.LOOKUPP4res{Status: status}}, true
	case nfs4.OP_NVERIFY:
		return nfs4.NfsResop4{Resop: op, Opnverify: &nfs4.NVERIFY4res{Status: status}}, true
	case nfs4.OP_OPEN:
		return nfs4.NfsResop4{Resop: op, Opopen: &nfs4.OPEN4res{Status: status}}, true
	case nfs4.OP_OPENATTR:
		return nfs4.NfsResop4{Resop: op, Opopenattr: &nfs4.OPENATTR4res{Status: status}}, true
	case nfs4.OP_OPEN_CONFIRM:
		return nfs4.NfsResop4{Resop: op, OpopenConfirm: &nfs4.OPENCONFIRM4res{Status: status}}, true
	case nfs4.OP_OPEN_DOWNGRADE:
		return nfs4.NfsResop4{Resop: op, OpopenDowngrade: &nfs4.OPENDOWNGRADE4res{Status: status}}, true
	case nfs4.OP_PUTFH:
		return nfs4.NfsResop4{Resop: op, Opputfh: &nfs4.PUTFH4res{Status: status}}, true
	case nfs4.OP_PUTPUBFH:
		return nfs4.NfsResop4{Resop: op, Opputpubfh: &nfs4.PUTPUBFH4res{Status: status}}, true
	case nfs4.OP_PUTROOTFH:
		return nfs4.NfsResop4{Resop: op, Opputrootfh: &nfs4.PUTROOTFH4res{Status: status}}, true
	case nfs4.OP_READ:
		return nfs4.NfsResop4{Resop: op, Opread: &nfs4.READ4res{Status: status}}, true
	case nfs4.OP_READDIR:
		return nfs4.NfsResop4{Resop: op, Opreaddir: &nfs4.READDIR4res{Status: status}}, true
	case nfs4.OP_READLINK:
		return nfs4.NfsResop4{Resop: op, Opreadlink: &nfs4.READLINK4res{Status: status}}, true
	case nfs4.OP_REMOVE:
		return nfs4.NfsResop4{Resop: op, Opremove: &nfs4.REMOVE4res{Status: status}}, true
	case nfs4.OP_RENAME:
		return nfs4.NfsResop4{Resop: op, Oprename: &nfs4.RENAME4res{Status: status}}, true
	case nfs4.OP_RENEW:
		return nfs4.NfsResop4{Resop: op, Oprenew: &nfs4.RENEW4res{Status: status}}, true
	case nfs4.OP_RESTOREFH:
		return nfs4.NfsResop4{Resop: op, Oprestorefh: &nfs4.RESTOREFH4res{Status: status}}, true
	case nfs4.OP_SAVEFH:
		return nfs4.NfsResop4{Resop: op, Opsavefh: &nfs4.SAVEFH4res{Status: status}}, true
	case nfs4.OP_SECINFO:
		return nfs4.NfsResop4{Resop: op, Opsecinfo: &nfs4.SECINFO4res{Status: status}}, true
	case nfs4.OP_SETATTR:
		return nfs4.NfsResop4{Resop: op, Opsetattr: &nfs4.SETATTR4res{Status: status}}, true
	case nfs4.OP_SETCLIENTID:
		return nfs4.NfsResop4{Resop: op, Opsetclientid: &nfs4.SETCLIENTID4res{Status: status}}, true
	case nfs4.OP_SETCLIENTID_CONFIRM:
		return nfs4.NfsResop4{Resop: op, OpsetclientidConfirm: &nfs4.SETCLIENTIDCONFIRM4res{Status: status}}, true
	case nfs4.OP_VERIFY:
		return nfs4.NfsResop4{Resop: op, Opverify: &nfs4.VERIFY4res{Status: status}}, true
	case nfs4.OP_WRITE:
		return nfs4.NfsResop4{Resop: op, Opwrite: &nfs4.WRITE4res{Status: status}}, true
	case nfs4.OP_RELEASE_LOCKOWNER:
		return nfs4.NfsResop4{Resop: op, OpreleaseLockowner: &nfs4.RELEASELOCKOWNER4res{Status: status}}, true
	case nfs4.OP_BACKCHANNEL_CTL:
		return nfs4.NfsResop4{Resop: op, OpbackchannelCtl: &nfs4.BACKCHANNELCTL4res{Status: status}}, true
	case nfs4.OP_BIND_CONN_TO_SESSION:
		return nfs4.NfsResop4{Resop: op, OpbindConnToSession: &nfs4.BINDCONNTOSESSION4res{Status: status}}, true
	case nfs4.OP_EXCHANGE_ID:
		return nfs4.NfsResop4{Resop: op, OpexchangeId: &nfs4.EXCHANGEID4res{Status: status}}, true
	case nfs4.OP_CREATE_SESSION:
		return nfs4.NfsResop4{Resop: op, OpcreateSession: &nfs4.CREATESESSION4res{Status: status}}, true
	case nfs4.OP_DESTROY_SESSION:
		return nfs4.NfsResop4{Resop: op, OpdestroySession: &nfs4.DESTROYSESSION4res{Status: status}}, true
	case nfs4.OP_FREE_STATEID:
		return nfs4.NfsResop4{Resop: op, OpfreeStateid: &nfs4.FREESTATEID4res{Status: status}}, true
	case nfs4.OP_GET_DIR_DELEGATION:
		return nfs4.NfsResop4{Resop: op, OpgetDirDelegation: &nfs4.GETDIRDELEGATION4res{Status: status}}, true
	case nfs4.OP_GETDEVICEINFO:
		return nfs4.NfsResop4{Resop: op, Opgetdeviceinfo: &nfs4.GETDEVICEINFO4res{Status: status}}, true
	case nfs4.OP_GETDEVICELIST:
		return nfs4.NfsResop4{Resop: op, Opgetdevicelist: &nfs4.GETDEVICELIST4res{Status: status}}, true
	case nfs4.OP_LAYOUTCOMMIT:
		return nfs4.NfsResop4{Resop: op, Oplayoutcommit: &nfs4.LAYOUTCOMMIT4res{Status: status}}, true
	case nfs4.OP_LAYOUTGET:
		return nfs4.NfsResop4{Resop: op, Oplayoutget: &nfs4.LAYOUTGET4res{Status: status}}, true
	case nfs4.OP_LAYOUTRETURN:
		return nfs4.NfsResop4{Resop: op, Oplayoutreturn: &nfs4.LAYOUTRETURN4res{Status: status}}, true
	case nfs4.OP_SECINFO_NO_NAME:
		return nfs4.NfsResop4{Resop: op, OpsecinfoNoName: &nfs4.SECINFONONAME4res{Status: status}}, true
	case nfs4.OP_SEQUENCE:
		return nfs4.NfsResop4{Resop: op, Opsequence: &nfs4.SEQUENCE4res{Status: status}}, true
	case nfs4.OP_SET_SSV:
		return nfs4.NfsResop4{Resop: op, OpsetSsv: &nfs4.SETSSV4res{Status: status}}, true
	case nfs4.OP_TEST_STATEID:
		return nfs4.NfsResop4{Resop: op, OptestStateid: &nfs4.TESTSTATEID4res{Status: status}}, true
	case nfs4.OP_WANT_DELEGATION:
		return nfs4.NfsResop4{Resop: op, OpwantDelegation: &nfs4.WANTDELEGATION4res{Status: status}}, true
	case nfs4.OP_DESTROY_CLIENTID:
		return nfs4.NfsResop4{Resop: op, OpdestroyClientid: &nfs4.DESTROYCLIENTID4res{Status: status}}, true
	case nfs4.OP_RECLAIM_COMPLETE:
		return nfs4.NfsResop4{Resop: op, OpreclaimComplete: &nfs4.RECLAIMCOMPLETE4res{Status: status}}, true
	case nfs4.OP_ALLOCATE:
		return nfs4.NfsResop4{Resop: op, Opallocate: &nfs4.ALLOCATE4res{Status: status}}, true
	case nfs4.OP_COPY:
		return nfs4.NfsResop4{Resop: op, Opcopy: &nfs4.COPY4res{Status: status}}, true
	case nfs4.OP_COPY_NOTIFY:
		return nfs4.NfsResop4{Resop: op, OpcopyNotify: &nfs4.COPYNOTIFY4res{CnrStatus: status}}, true
	case nfs4.OP_DEALLOCATE:
		return nfs4.NfsResop4{Resop: op, Opdeallocate: &nfs4.DEALLOCATE4res{Status: status}}, true
	case nfs4.OP_IO_ADVISE:
		return nfs4.NfsResop4{Resop: op, OpioAdvise: &nfs4.IOADVISE4res{IorStatus: status}}, true
	case nfs4.OP_LAYOUTERROR:
		return nfs4.NfsResop4{Resop: op, Oplayouterror: &nfs4.LAYOUTERROR4res{Status: status}}, true
	case nfs4.OP_LAYOUTSTATS:
		return nfs4.NfsResop4{Resop: op, Oplayoutstats: &nfs4.LAYOUTSTATS4res{Status: status}}, true
	case nfs4.OP_OFFLOAD_CANCEL:
		return nfs4.NfsResop4{Resop: op, OpoffloadCancel: &nfs4.OFFLOADCANCEL4res{Status: status}}, true
	case nfs4.OP_OFFLOAD_STATUS:
		return nfs4.NfsResop4{Resop: op, OpoffloadStatus: &nfs4.OFFLOADSTATUS4res{Status: status}}, true
	case nfs4.OP_READ_PLUS:
		return nfs4.NfsResop4{Resop: op, OpreadPlus: &nfs4.READPLUS4res{Status: status}}, true
	case nfs4.OP_SEEK:
		return nfs4.NfsResop4{Resop: op, Opseek: &nfs4.SEEK4res{SaStatus: status}}, true
	case nfs4.OP_WRITE_SAME:
		return nfs4.NfsResop4{Resop: op, OpwriteSame: &nfs4.WRITESAME4res{WsrStatus: status}}, true
	case nfs4.OP_CLONE:
		return nfs4.NfsResop4{Resop: op, Opclone: &nfs4.CLONE4res{Status: status}}, true
	case nfs4.OP_ILLEGAL:
		return nfs4.NfsResop4{Resop: op, Opillegal: &nfs4.ILLEGAL4res{Status: status}}, true
	}
	return nfs4.NfsResop4{}, false
}
