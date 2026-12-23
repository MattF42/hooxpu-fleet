CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -std=gnu11 -D_GNU_SOURCE
CPPFLAGS = -Isrc -Iyyjson -DHUB_BUILD_ID=\"$(VERSION)\"
LDFLAGS ?=
LDLIBS   = -lssl -lcrypto -lpthread

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")

SRCS = \
	src/hooxpu_hub_main.c \
	src/fleet_hub.c \
	src/fleet_proto.c \
	src/fleet_yield.c \
	src/fleet_crypto.c \
	src/fleet_lan.c \
	src/fleet_mdns.c \
	yyjson/yyjson.c

OBJS = $(SRCS:.c=.o)
TARGET = hooxpu-hub

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

%.o: %.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJS) $(TARGET)
