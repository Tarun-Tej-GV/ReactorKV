CXX := g++
CXXFLAGS := -std=c++17 -O3 -march=native -DNDEBUG -Wall -Wextra

SRCS := src/server.cpp src/hashtable.cpp src/avl.cpp src/zset.cpp
OBJS := $(SRCS:.cpp=.o)

all: server client bench

server: $(OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $^

client: src/client.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

src/%.o: src/%.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

bench: tests/bench.cpp
	$(CXX) -std=c++17 -O3 -pthread -o $@ $<

clean:
	rm -f $(OBJS) server client bench

.PHONY: all clean