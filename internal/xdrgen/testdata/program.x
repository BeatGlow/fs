struct args { unsigned int n; };

program TEST_PROGRAM {
	version TEST_V1 {
		void TESTPROC_NULL(void) = 0;
		unsigned int TESTPROC_ADD(args, unsigned int) = 1;
	} = 1;
} = 0x20000001;
