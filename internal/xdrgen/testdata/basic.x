/* Scalars, typedefs, enums and structs. */
const MAXNAME = 16;
const BIG = 0xffffffffffffffff;
const NEG = -3;

% passthrough C line, ignored
enum color { RED = 0, GREEN = 1, BLUE = MAXNAME };

typedef opaque fh<MAXNAME>;
typedef opaque cookie[8];
typedef string label<>;
typedef unsigned int word;
typedef word words<>;
typedef unsigned hyper counter;
typedef counter counters[2];
typedef fh handle;

struct sample {
	int a;
	unsigned int b;
	hyper c;
	unsigned hyper d;
	bool e;
	color f;
	fh g;
	cookie h;
	label i;
	words j<MAXNAME>;
	string k<MAXNAME>;
	opaque l<>;
	opaque m[5];
	uint32_t n[2];
	handle o<3>;
	sample *p;
};
