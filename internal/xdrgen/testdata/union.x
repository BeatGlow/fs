enum kind { K_NONE = 0, K_NUM = 1, K_STR = 2, K_PAIR = 3 };

struct pair { int x; int y; };

union value switch (kind k) {
case K_NONE:
	void;
case K_NUM:
	unsigned int num;
case K_STR:
case K_PAIR:
	pair pr;
};

union result switch (kind status) {
case K_NUM:
	string text<8>;
default:
	void;
};

union flag switch (bool present) {
case TRUE:
	value v;
case FALSE:
	void;
};

union flavor switch (uint32_t f) {
case AUTH_SYS:
	opaque body<>;
case 7:
	pair seven;
default:
	opaque other<4>;
};
