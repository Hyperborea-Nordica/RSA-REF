# Makefile for RSAREF Windows CLI utility
# Usage: make (or gmake on some systems)

CC = gcc
CFLAGS = -O2 -Wall -std=c89 -D_WIN32
LDFLAGS = 

# Source files
SOURCES = DESC.C DIGIT.C MD2C.C MD5C.C NN.C PRIME.C R_DH.C R_ENCODE.C \
          R_ENHANC.C R_KEYGEN.C R_RANDOM.C R_STDLIB.C RSA.C rsa_cli.c

# Object files
OBJECTS = $(SOURCES:.C=.o)
OBJECTS := $(OBJECTS:.c=.o)

# Target executable
TARGET = rsa_cli.exe

# Default target
all: $(TARGET)

# Link executable
$(TARGET): $(OBJECTS)
	$(CC) $(LDFLAGS) -o $(TARGET) $(OBJECTS)

# Compile source files (force C mode for .C files)
DESC.o: DESC.C GLOBAL.H RSAREF.H DES.H
	$(CC) -x c $(CFLAGS) -c DESC.C -o DESC.o

DIGIT.o: DIGIT.C GLOBAL.H RSAREF.H NN.H DIGIT.H
	$(CC) -x c $(CFLAGS) -c DIGIT.C -o DIGIT.o

MD2C.o: MD2C.C GLOBAL.H MD2.H
	$(CC) -x c $(CFLAGS) -c MD2C.C -o MD2C.o

MD5C.o: MD5C.C GLOBAL.H MD5.H
	$(CC) -x c $(CFLAGS) -c MD5C.C -o MD5C.o

NN.o: NN.C GLOBAL.H RSAREF.H NN.H DIGIT.H
	$(CC) -x c $(CFLAGS) -c NN.C -o NN.o

PRIME.o: PRIME.C GLOBAL.H RSAREF.H R_RANDOM.H NN.H PRIME.H
	$(CC) -x c $(CFLAGS) -c PRIME.C -o PRIME.o

R_DH.o: R_DH.C GLOBAL.H RSAREF.H R_RANDOM.H NN.H PRIME.H
	$(CC) -x c $(CFLAGS) -c R_DH.C -o R_DH.o

R_ENCODE.o: R_ENCODE.C GLOBAL.H RSAREF.H
	$(CC) -x c $(CFLAGS) -c R_ENCODE.C -o R_ENCODE.o

R_ENHANC.o: R_ENHANC.C GLOBAL.H RSAREF.H R_RANDOM.H RSA.H
	$(CC) -x c $(CFLAGS) -c R_ENHANC.C -o R_ENHANC.o

R_KEYGEN.o: R_KEYGEN.C GLOBAL.H RSAREF.H R_RANDOM.H NN.H PRIME.H
	$(CC) -x c $(CFLAGS) -c R_KEYGEN.C -o R_KEYGEN.o

R_RANDOM.o: R_RANDOM.C GLOBAL.H RSAREF.H R_RANDOM.H MD5.H
	$(CC) -x c $(CFLAGS) -c R_RANDOM.C -o R_RANDOM.o

R_STDLIB.o: R_STDLIB.C GLOBAL.H RSAREF.H
	$(CC) -x c $(CFLAGS) -c R_STDLIB.C -o R_STDLIB.o

RSA.o: RSA.C GLOBAL.H RSAREF.H R_RANDOM.H RSA.H NN.H
	$(CC) -x c $(CFLAGS) -c RSA.C -o RSA.o

rsa_cli.o: rsa_cli.c GLOBAL.H RSAREF.H R_RANDOM.H RSA.H
	$(CC) $(CFLAGS) -c rsa_cli.c -o rsa_cli.o

# Clean target (Windows compatible)
clean:
	-del /Q $(OBJECTS) $(TARGET) 2>NUL || exit 0

# Rebuild
rebuild: clean all

.PHONY: all clean rebuild

