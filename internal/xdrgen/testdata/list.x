struct node {
	unsigned int id;
	node *next;
};

struct entry {
	string name<>;
	entry *rest;
	unsigned int tail;
};

struct holder {
	node *head;
	node *spare;
	bool done;
};

struct unused {
	int never;
};
