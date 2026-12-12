CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=c11 -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=2

UNAME_S := $(shell uname -s 2>/dev/null || echo Linux)
ifeq ($(UNAME_S),Darwin)
    TARGET := libonix_sandbox.dylib
    LDFLAGS := -dynamiclib
else
    TARGET := libonix_sandbox.so
    LDFLAGS := -shared -Wl,-z,relro,-z,now
endif

all: $(TARGET)

$(TARGET): onix_sandbox.c onix_sandbox.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ onix_sandbox.c

clean:
	rm -f libonix_sandbox.so libonix_sandbox.dylib onix_sandbox.dll

.PHONY: all clean
