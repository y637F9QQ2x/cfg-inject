# cfg-inject BOF -- ComponentFilter-gated shared-section injection.

NAME    := cfg_inject
SRC     := src
COMMON  := $(SRC)/common

CC_X64  := x86_64-w64-mingw32-gcc
CC_X86  := i686-w64-mingw32-gcc
STRIP64 := x86_64-w64-mingw32-objcopy --strip-unneeded
STRIP86 := i686-w64-mingw32-objcopy --strip-unneeded

CFLAGS  := -I$(COMMON) -Os -fno-jump-tables -fno-asynchronous-unwind-tables -c -DBOF
WARN    := -Wall -Wextra

all: $(NAME).x64.o $(NAME).x86.o

$(NAME).x64.o: $(SRC)/entry.c
	$(CC_X64) $(CFLAGS) $(WARN) -o $@ $(SRC)/entry.c
	$(STRIP64) $@

$(NAME).x86.o: $(SRC)/entry.c
	$(CC_X86) $(CFLAGS) $(WARN) -o $@ $(SRC)/entry.c
	$(STRIP86) $@

# Standalone test exe -- links ntdll for Nt* API stubs via import lib.
test: $(SRC)/entry.c
	$(CC_X64) -I$(COMMON) -g -O0 -DTEST -o $(NAME).exe $(SRC)/entry.c $(COMMON)/beacon_stubs.c -ladvapi32 -lntdll

# Verify no CRT helper relocations in the COFF object.
verify: $(NAME).x64.o
	@objdump -r $(NAME).x64.o | grep -E '__chkstk_ms|__udivdi3|__divdi3|__u?moddi3' \
	  && echo "WARNING: CRT helper relocation present" || echo "OK: no CRT helper relocations"
	@echo "--- .rdata string check ---"
	@objdump -s -j .rdata $(NAME).x64.o 2>/dev/null || echo "(no .rdata section)"
	@echo "--- sensitive string check ---"
	@strings $(NAME).x64.o | grep -iE 'ntdll|kernel32|kernelbase|advapi|NtAlloc|NtWrite|NtProtect|NtCreate|NtMap|NtQueue' \
	  && echo "WARNING: sensitive strings found" || echo "OK: no sensitive strings"

clean:
	rm -f *.o *.exe

.PHONY: all test verify clean
