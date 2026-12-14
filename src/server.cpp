#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>
#include <vector>
#include <netinet/in.h>
#include <cstring>
#include <string>
#include <cassert>
#include <sys/poll.h>
#include <math.h>
#include "hashtable.h"
#include "zset.h"
#include <ctime>
#include "list.h"

#define container_of(ptr,T,member) ((T*)((char*)(ptr) - offsetof(T,member)))

const size_t k_max_msg = 32<<20;
const size_t k_max_args = 200'000;


static void msg(const char * msg){
    fprintf(stderr,"%s\n",msg);
}
static void die(const char * msg){
    perror(msg);
    exit(EXIT_FAILURE);
}
static void msg_errno(const char* msg){
    fprintf(stderr,"[errno : %d], %s\n",errno,msg);
}


static uint64_t get_monotonic_msec(){
    timespec tv = {0,0};
    clock_gettime(CLOCK_MONOTONIC, &tv);
    return (uint64_t(tv.tv_sec)*1000 + (uint64_t)tv.tv_nsec/1'000'000);
}

static void set_fd_nb(int fd){
    errno=0;
    int flags = fcntl(fd,F_GETFL,0);
    if(errno){
        die("fcntl() error");
    }
    flags |= O_NONBLOCK;
    fcntl(fd,F_SETFL,flags);
    if(errno){
        die("fcntl() error");
    }
}

static void buf_append_u8(std::vector<uint8_t>&vec,uint8_t data){
    vec.push_back(data);
}
static void buf_append_u32(std::vector<uint8_t>&vec,uint32_t data){
    vec.insert(vec.end(),(uint8_t*)&data,(uint8_t*)&data +4);
}
static void buf_append_i64(std::vector<uint8_t>&vec, int64_t data) {
    vec.insert(vec.end(),(uint8_t *)&data,(uint8_t *)&data+8);
}
static void buf_append_dbl(std::vector<uint8_t>&vec, double data) {
    vec.insert(vec.end(),(uint8_t*)&data,(uint8_t*)&data+8);
}
static void buf_append(std::vector<uint8_t>&vec, const uint8_t *buff, size_t n){
    vec.insert(vec.end(),buff,buff+n);
}
static void buf_consume(std::vector<uint8_t>&vec, size_t len){
    vec.erase(vec.begin(),vec.begin()+len);
}

struct Conn{
    int fd=-1;
    
    bool want_read=false;
    bool want_write=false;
    bool want_close=false;
    
    std::vector<uint8_t> incoming;
    std::vector<uint8_t> outgoing;

    uint64_t last_active_ms=0;
    DList idle_node;
};


static struct{
    HMap db;
    std::vector<Conn*> fd2conn; // clients
    DList idle_list; //timers for idle clients
} g_data;


static void conn_destroy(Conn *conn){
    close(conn->fd);
    g_data.fd2conn[conn->fd]=nullptr;
    dlist_detach(&conn->idle_node);
    delete conn;
}

static int32_t handle_accept(int fd){
    sockaddr_in client_addr;
    socklen_t addrlen = sizeof(client_addr);
    int connfd = accept(fd, (struct sockaddr *)&client_addr, &addrlen);
    if(connfd<0){
        msg_errno("accept()");
        return -1;
    }
    fprintf(stderr,"New connection (port): %u\n",ntohs(client_addr.sin_port));
    
    set_fd_nb(connfd);
    Conn * conn = new Conn{};
    conn->fd = connfd;
    conn->want_read=true;
    conn->last_active_ms = get_monotonic_msec();
    dlist_insert_before(&g_data.idle_list, &conn->idle_node);

    if(g_data.fd2conn.size()<= (size_t)conn->fd){
        g_data.fd2conn.resize(conn->fd+1);
    }
    assert(!g_data.fd2conn[conn->fd]);
    g_data.fd2conn[conn->fd] = conn;
    
    return 0;
}

static bool read_u32(const uint8_t* &curr, const uint8_t* end, uint32_t&out){
    if(curr+4>end){
        return false;
    }
    memcpy(&out,curr,4);
    curr+=4;
    return true;
}

static bool read_str(const uint8_t*&curr, const uint8_t* end, size_t n,std::string&out){
    if(curr+n>end){
        return false;
    }
    out.assign(curr,curr+n);
    curr+=n;
    return true;
}

static int32_t parse_req(const uint8_t* data, size_t size, std::vector<std::string>&out){
    const uint8_t* end = data+size;
    uint32_t nstr=0;
    if(!read_u32(data,end,nstr)){
        return -1;
    }
    if(nstr>k_max_args){
        msg("too many arguments");
        return -1;
    }

    out.resize(nstr);
    for(uint32_t i=0;i<nstr;i++){
        uint32_t n=0;
        if(!read_u32(data,end,n)){
            return -1;
        }
        if(!read_str(data, end, n, out[i])){
            return -1;
        }
    }
    if(data!=end){
        return -1;
    }
    return 0;
}

enum {
    TAG_NIL = 0,    // nil
    TAG_ERR = 1,    // error code + msg
    TAG_STR = 2,    // string
    TAG_INT = 3,    // int64
    TAG_DBL = 4,    // double
    TAG_ARR = 5,    // array
};
enum {
    ERR_UNKNOWN = 1,    // unknown command
    ERR_TOO_BIG = 2,    // response too big
    ERR_BAD_TYP = 3,    // unexpected value type
    ERR_BAD_ARG = 4,    // bad arguments
};

static void out_nil(std::vector<uint8_t>&vec){
    buf_append_u8(vec,TAG_NIL);
}
static void out_str(std::vector<uint8_t>&vec, const uint8_t* data, size_t len){
    buf_append_u8(vec,TAG_STR);
    buf_append_u32(vec,(uint32_t)len);
    buf_append(vec,data,len);
}
static void out_int(std::vector<uint8_t>&vec,int64_t val){
    buf_append_u8(vec,TAG_INT);
    buf_append_i64(vec, val);
}
static void out_dbl(std::vector<uint8_t>&vec,double val){
    buf_append_u8(vec, TAG_DBL);
    buf_append_dbl(vec, val);
}
static void out_arr(std::vector<uint8_t>&vec, uint32_t n){
    buf_append_u8(vec,TAG_ARR);
    buf_append_u32(vec,n);
}
static void out_err(std::vector<uint8_t>&vec, uint32_t code, const char* msg){
    buf_append_u8(vec,TAG_ERR);
    buf_append_u32(vec, code);
    size_t len = strlen(msg);
    buf_append_u32(vec,(uint32_t)len);
    buf_append(vec, (const uint8_t*)msg, len);
}
static size_t out_begin_arr(std::vector<uint8_t>&vec){
    buf_append_u8(vec, TAG_ARR);
    buf_append_u32(vec, 0); 
    return vec.size() - 4; 
}
static void out_end_arr(std::vector<uint8_t>&vec,size_t ctx, uint32_t n){
    assert(vec[ctx-1]==TAG_ARR);
    memcpy(&vec[ctx],&n,4);
}


enum {
    T_INIT  = 0,
    T_STR   = 1,    // string
    T_ZSET  = 2,    // sorted set
};

struct Entry{
    HNode node;
    std::string key;

    uint32_t type=0;
    
    std::string str;
    ZSet zset;
};

static Entry *entry_new(uint32_t type) {
    Entry *ent = new Entry();
    ent->type = type;
    return ent;
}

static void entry_del(Entry *ent) {
    if (ent->type == T_ZSET) {
        zset_clear(&ent->zset);
    }
    delete ent;
}

struct LookupKey {
    struct HNode node;  // hashtable node
    std::string key;
};

static bool entry_eq(HNode *lhs, HNode *rhs){
    LookupKey *left = container_of(lhs, LookupKey, node);
    LookupKey *right = container_of(rhs,LookupKey,node);
    return left->key == right->key;
}

static uint64_t str_hash(const uint8_t* data, size_t len) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= data[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

static void do_get(std::vector<std::string>&cmd, std::vector<uint8_t>&out){
    LookupKey key;
    key.key.swap(cmd[1]);
    key.node.hcode = str_hash((uint8_t*)key.key.data(), key.key.size());

    HNode *node = hm_lookup(&g_data.db,&key.node,&entry_eq);
    if(!node){
        out_nil(out);
        return;
    }
    
    Entry *ent = container_of(node, Entry, node);
    if(ent->type!=T_STR){
        return out_err(out,ERR_BAD_TYP,"not a string value");
    }
    out_str(out,(uint8_t*)ent->str.data(),ent->str.size());
}

static void do_set(std::vector<std::string>&cmd, std::vector<uint8_t>&out){
    LookupKey key;
    key.key.swap(cmd[1]);
    key.node.hcode = str_hash((uint8_t*)key.key.data(),key.key.size());
    HNode *node= hm_lookup(&g_data.db,&key.node, &entry_eq);
    if(node){
        Entry *ent = container_of(node, Entry, node);
        if(ent->type!=T_STR){
            return out_err(out, ERR_BAD_TYP, "a non-string value exists");
        }
        ent->str.swap(cmd[2]);
        return out_nil(out);
    }
    
    Entry *entry = entry_new(T_STR);
    entry->key.swap(key.key);
    entry->str.swap(cmd[2]);
    entry->node.hcode=key.node.hcode;
    hm_insert(&g_data.db,&entry->node);
    out_nil(out);
}

static void do_del(std::vector<std::string>&cmd, std::vector<uint8_t>&out){
    LookupKey key;
    key.key.swap(cmd[1]);
    key.node.hcode = str_hash((uint8_t*)key.key.data(),key.key.size());

    HNode *node = hm_delete(&g_data.db,&key.node,&entry_eq);
    if(node){
        entry_del(container_of(node, Entry, node));
        return out_int(out,1);
    }
    return out_int(out,0);
}

static bool cb_keys(HNode *node, void *arg){
    std::vector<uint8_t> &out = *((std::vector<uint8_t>*)arg);
    const std::string &key = container_of(node, Entry,node)->key;
    out_str(out,(uint8_t*)key.data(),key.size());
    return true;
}

static void do_keys(std::vector<std::string>&, std::vector<uint8_t>&out){
    out_arr(out,(uint32_t)hm_size(&g_data.db));
    hm_foreach(&g_data.db,&cb_keys, (void*)&out);
}

static bool str2dbl(const std::string &s, double &out) {
    if(s.empty()) return false;
    
    char *endp = nullptr;
    out = strtod(s.c_str(), &endp);
    return endp == s.c_str() + s.size() && !isnan(out);
}
static bool str2int(const std::string &s, int64_t &out) {
    if(s.empty()) return false;
    
    char *endp = nullptr;
    errno = 0;
    out = strtoll(s.c_str(), &endp, 10);
    return errno != ERANGE && endp == s.c_str() + s.size();
}

// zadd zset score name
static void do_zadd(std::vector<std::string>&cmd, std::vector<uint8_t>&out){
    double score=0;

    if(!str2dbl(cmd[2], score)){
        return out_err(out,ERR_BAD_ARG,"expect float");
    }

    LookupKey key;
    key.key.swap(cmd[1]);
    key.node.hcode = str_hash((uint8_t*)key.key.data(),key.key.size());
    HNode *hnode = hm_lookup(&g_data.db,&key.node,&entry_eq);

    Entry *ent =nullptr;
    if(!hnode){
        ent = entry_new(T_ZSET);
        ent->key.swap(key.key);
        ent->node.hcode = key.node.hcode;
        hm_insert(&g_data.db,&ent->node);
    }else{
        ent = container_of(hnode, Entry, node);
        if(ent->type!=T_ZSET){
            return out_err(out,ERR_BAD_TYP,"expect zset");
        }
    }

    bool added = zset_insert(&ent->zset, cmd[3].data(), cmd[3].size(), score);
    return out_int(out,(int64_t)added);
}

static const ZSet k_empty_zset;
static ZSet *expect_zset(std::string& s){
    LookupKey key;
    key.key.swap(s);
    key.node.hcode = str_hash((uint8_t*)key.key.data(),key.key.size());
    HNode *hnode = hm_lookup(&g_data.db,&key.node,&entry_eq);

    if(!hnode){
        return (ZSet*)&k_empty_zset; // return empty set
    }
    Entry *ent = container_of(hnode,Entry,node);
    if(ent->type==T_ZSET){
        return &ent->zset;
    }
    return nullptr;
}

// zrem zset name
static void do_zrem(std::vector<std::string>&cmd,std::vector<uint8_t>&out){
    ZSet *zset = expect_zset(cmd[1]);
    if(!zset){
        return out_err(out,ERR_BAD_TYP,"expect zset");
    }

    ZNode *znode= zset_lookup(zset,cmd[2].data(), cmd[2].size());
    if(znode){
        zset_delete(zset,znode);
        return out_int(out,1);
    }
    return out_int(out,0);
}

// zscore zset name
static void do_zscore(std::vector<std::string>&cmd , std::vector<uint8_t>& out){

    ZSet *zset = expect_zset(cmd[1]);
    if(!zset){
        return out_err(out,ERR_BAD_TYP,"expect zset");
    }

    ZNode *znode = zset_lookup(zset, cmd[2].data(), cmd[2].size());
    if(!znode){
        return out_nil(out);
    }
    return out_dbl(out,znode->score);
}

// zquery zset score name offset limit
static void do_zquery(std::vector<std::string>&cmd, std::vector<uint8_t>&out){
    double score=0;
    if(!str2dbl(cmd[2],score)){
        return out_err(out,ERR_BAD_ARG,"expect fp number");
    }

    int64_t offset=0,limit=0;
    if(!str2int(cmd[4],offset) || !str2int(cmd[5],limit)){
        return out_err(out,ERR_BAD_ARG,"expect int");
    }

    const std::string &name = cmd[3];
    ZSet *zset = expect_zset(cmd[1]);

    if(!zset){
        return out_err(out,ERR_BAD_TYP,"expect zset");
    }

    if(limit<=0){
        return out_arr(out,0);
    }

    ZNode *znode = zset_seekge(zset,score,name.data(),name.size());
    znode = znode_offset(znode, offset);

    size_t ctx = out_begin_arr(out);
    int64_t n=0;
    // if limit is odd, then it an extra element is added to ensure we send (name,score), not sending just name
    while(znode && n<limit){
        out_str(out,(uint8_t*)znode->name,znode->len);
        out_dbl(out,znode->score);
        znode = znode_offset(znode,1);
        n+=2;
    }
    out_end_arr(out,ctx,(uint32_t)n);
}

static void do_request(std::vector<std::string>&cmd, std::vector<uint8_t>&out){
    if(cmd.size()==2 && cmd[0]=="get"){
        return do_get(cmd,out);
    }else if(cmd.size()==3 && cmd[0]=="set"){
        return do_set(cmd,out);
    }else if(cmd.size()==2 && cmd[0]=="del"){
        return do_del(cmd,out);
    }else if(cmd.size()==1 && cmd[0]=="keys"){
        return do_keys(cmd,out);
    }else if (cmd.size()==4 && cmd[0]=="zadd"){
        return do_zadd(cmd,out);
    }else if(cmd.size()==3 && cmd[0]=="zrem"){
        return do_zrem(cmd,out);
    }else if(cmd.size()==3 && cmd[0]=="zscore"){
        return do_zscore(cmd,out);
    }else if(cmd.size()==6 && cmd[0]=="zquery"){
        return do_zquery(cmd,out);
    }
    else{
        out_err(out,ERR_UNKNOWN,"unknown command");
    }
}

static void response_begin(std::vector<uint8_t>&out, size_t *header){
    *header = out.size();
    buf_append_u32(out, 0); // reserve space for length of response
}
static size_t response_size(std::vector<uint8_t>&out, size_t header){
    return out.size()- (header+4);
}
static void response_end(std::vector<uint8_t>&out, size_t header){
    size_t msg_size = response_size(out, header);
    if(msg_size > k_max_msg){
        out.resize(header+4);
        out_err(out,ERR_TOO_BIG,"response is too big");
        msg_size = response_size(out,header);
    }
    uint32_t len = (uint32_t)msg_size;
    memcpy(&out[header],&len,4);
}

static bool try_one_request(Conn *conn){
    if(conn->incoming.size()<4){
        return false;
    }

    uint32_t len = 0;
    memcpy(&len,conn->incoming.data(),4);
    if(len>k_max_msg){
        msg("too long");
        conn->want_close=true;
        return false;
    }

    if(4+len> conn->incoming.size()){
        return false;
    }

    const uint8_t* request = &conn->incoming[4];
    std::vector<std::string> cmd;
    if(parse_req(request,len, cmd)<0){
        msg("bad request");
        conn->want_close=true;
        return false;
    }

    size_t header_pos=0;
    response_begin(conn->outgoing,&header_pos);
    do_request(cmd,conn->outgoing);
    response_end(conn->outgoing, header_pos);

    buf_consume(conn->incoming,4+len);
    return true;
}

static void handle_write(Conn *conn){
    assert(conn->outgoing.size()>0);
    ssize_t rv = write(conn->fd,conn->outgoing.data(),conn->outgoing.size());
    if(rv<0 && errno==EAGAIN){
        return;
    }
    if(rv<=0){
        if(rv<0) msg_errno("write()");
        else msg("write() error");
        conn->want_close=true;
        return;
    }

    buf_consume(conn->outgoing, rv);

    if(conn->outgoing.size()==0){
        conn->want_read=true;
        conn->want_write=false;
    }
}

static void handle_read(Conn *conn){
    static uint8_t buff[64<<10]={};
    ssize_t rv = read(conn->fd,buff,sizeof(buff));

    if(rv<0 && errno==EAGAIN){
        return;
    }
    if(rv<0){
        msg_errno("read()");
        conn->want_close=true;
        return;
    }
    if(rv==0){
        if(conn->incoming.size()==0){
            msg("client closed");
        }else{
            msg("unexpected EOF");
        }
        conn->want_close=true;
        return;
    }

    buf_append(conn->incoming, buff, rv);

    while(try_one_request(conn)){};

    if(conn->outgoing.size()>0){
        conn->want_write=true;
        conn->want_read=false;
        handle_write(conn);
    }
    
}

const uint64_t k_idle_timeout_ms = 30'000; // 30 seconds

static int32_t next_timer_ms(){
    if(dlist_empty(&g_data.idle_list)){
        return -1;
    }
    uint64_t now_ms = get_monotonic_msec();
    Conn *conn  = container_of(g_data.idle_list.next, Conn, idle_node);
    uint64_t next_ms = conn->last_active_ms + k_idle_timeout_ms;
    if(next_ms <= now_ms){
        return 0;
    }
    return (int32_t)(next_ms-now_ms);
    
}

static void process_timers(){
    uint64_t now_ms = get_monotonic_msec();
    while(!dlist_empty(&g_data.idle_list)){
        Conn *conn = container_of(g_data.idle_list.next,Conn,idle_node);
        uint64_t next_ms = k_idle_timeout_ms + conn->last_active_ms;
        if(next_ms >= now_ms){
            break;
        }

        fprintf(stderr,"closing idle connection: %d\n",conn->fd);
        conn_destroy(conn);
    }
}


int main(){
    
    dlist_init(&g_data.idle_list);
    
    int fd = socket(AF_INET,SOCK_STREAM,0);
    if(fd<0){
        die("socket()");
    }
    int val=1;
    if(setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&val,sizeof(val))){
        die("setsockopt()");
    }
    
    sockaddr_in server_addr{};
    server_addr.sin_family = AF_INET;
    server_addr.sin_port=htons(2525);
    server_addr.sin_addr.s_addr = htonl(0);
    if(bind(fd,(sockaddr*)&server_addr,sizeof(server_addr))){
        die("bind()");
    }
    
    set_fd_nb(fd);
    
    if(listen(fd,SOMAXCONN)){
        die("listen()");
    }


    std::vector<pollfd> poll_args;
    while(true){
        poll_args.clear();

        pollfd pfd = {fd,POLLIN,0};
        poll_args.push_back(pfd);
        for(Conn * conn : g_data.fd2conn){
            if(!conn) continue;
            pollfd pfd = {conn->fd,POLLERR,0};
            if(conn->want_read){
                pfd.events |= POLLIN;
            }
            if(conn->want_write){
                pfd.events |= POLLOUT;
            }
            poll_args.push_back(pfd);
        }

        int32_t timeout_ms = next_timer_ms();        
        if(poll(poll_args.data(),(nfds_t)poll_args.size(),timeout_ms)<0){
            if(errno==EINTR){
                continue;
            }
            else die("poll()");
        }

        //server
        if(poll_args[0].revents){
            handle_accept(fd); 
        }

        // clients 
        for(size_t i=1;i<poll_args.size();i++){
            uint32_t ready = poll_args[i].revents;
            if(!ready) continue;

            Conn *conn = g_data.fd2conn[poll_args[i].fd];
            
            conn->last_active_ms = get_monotonic_msec();
            dlist_detach(&conn->idle_node);
            dlist_insert_before(&g_data.idle_list, &conn->idle_node);
            
            if(ready&POLLIN){
                assert(conn->want_read);
                handle_read(conn);
            }
            if(ready&POLLOUT){
                assert(conn->want_write);
                handle_write(conn);
            }
            if((ready&POLLERR) || conn->want_close){
                conn_destroy(conn);
            }
        }
        process_timers();
    }

    return 0;    
}