MAKEFLAGS += -s

NAME = md5some
CCx64 = x86_64-w64-mingw32-gcc

all: clean x64

x64:
	$(CCx64) md5some.c -l bcrypt -m64 -o bin/$(NAME).exe

clean:
	@rm -f ./bin/*.exe