#include "zset.h"
#include "avl.h"
#include "hashtable.h"
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <cassert>

#define container_of(ptr,T,member) ((T*)(((char *)ptr) - offsetof(T, member)))

static uint64_t str_hash(const uint8_t* data, size_t len) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= data[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

// len is length of name
static ZNode *znode_new(const char *name, size_t len, double score){
    ZNode *node = (ZNode*)malloc(sizeof(ZNode)+len);
    avl_init(&node->tree);
    node->hmap.next = nullptr;
    node->hmap.hcode = str_hash((uint8_t*)name,len);
    node->score = score;
    node->len = len;
    memcpy(&node->name[0],name,len);
    return node;
}

static void znode_del(ZNode *node){
    free(node);
}

struct HKey{ // just for hashtable lookup (helper struct)
    HNode node;
    const char *name = nullptr;
    size_t len =0;
};

static bool hcmp(HNode *node, HNode *key){
    ZNode *znode = container_of(node,ZNode,hmap);
    HKey *hkey = container_of(key, HKey, node);
    if(znode->len!=hkey->len){
        return false;
    }
    return (memcmp(znode->name,hkey->name,hkey->len)==0);
}

ZNode *zset_lookup(ZSet *zset, const char*name, size_t len){
    if(!zset->root){
        return nullptr;
    }

    HKey hkey;
    hkey.node.hcode = str_hash((uint8_t*)name,len);
    hkey.name =name;
    hkey.len=len;
    HNode *found = hm_lookup(&zset->hmap,&hkey.node,&hcmp);
    if(!found){
        return nullptr;
    }
    return container_of(found, ZNode, hmap);
}






// tree functions 

static size_t min(size_t lhs, size_t rhs){
    return lhs<rhs ? lhs : rhs;
}

// (lhs.score, lhs.name) < (rhs.score, rhs.name)
static bool zless(AVLNode *lhs, AVLNode *rhs){
    ZNode *zleft = container_of(lhs, ZNode, tree);
    ZNode *zright = container_of(rhs,ZNode,tree);
    if(zleft->score != zright->score){
        return zleft->score < zright->score;
    }
    int rv = memcmp(zleft->name,zright->name,min(zleft->len,zright->len));
    if(rv!=0){
        return (rv<0);
    }
    return zleft->len < zright->len;
}

static void tree_insert(ZSet *zset, ZNode *node){
    AVLNode *parent = nullptr;
    AVLNode **from = &zset->root;
    while(*from){
        parent = *from;
        from = zless(&node->tree,parent) ? &parent->left : &parent->right;
    }
    *from = &node->tree;
    node->tree.parent = parent;
    zset->root = avl_fix(&node->tree);
}

static void zset_update(ZSet *zset, ZNode *node, double score){
    zset->root = avl_del(&node->tree);
    avl_init(&node->tree);
    node->score = score;
    tree_insert(zset,node);
}

bool zset_insert(ZSet *zset, const char *name, size_t len, double score){
    if(ZNode *node = zset_lookup(zset, name, len)){
        zset_update(zset,node,score);
        return false;
    }

    ZNode *node = znode_new(name, len, score);
    hm_insert(&zset->hmap,&node->hmap);
    tree_insert(zset,node);
    return true;
}

void zset_delete(ZSet *zset, ZNode *node){
    HKey key;
    key.node.hcode = node->hmap.hcode;
    key.len = node->len;
    key.name = node->name;

    HNode *found = hm_delete(&zset->hmap,&key.node, &hcmp); // remove from hmap
    assert(found);
    (void) found;
    
    zset->root = avl_del(&node->tree); // remove from tree
    znode_del(node); // remove from memory
}

static bool zless(AVLNode *lhs, double score, const char *name, size_t len){
    ZNode *zleft = container_of(lhs, ZNode, tree);
    if(zleft->score != score){
        return zleft->score < score;
    }
    int rv = memcmp(zleft->name,name,min(len,zleft->len));
    if(rv!=0){
        return (rv<0);
    }
    return zleft->len < len;
}

ZNode *zset_seekge(ZSet *zset, double score, const char *name, size_t len){
    AVLNode *found=nullptr;
    for(AVLNode *node = zset->root;node;){
        if(zless(node,score,name,len)){
            node = node->right;
        }else{
            found=node;
            node=node->left;
        }
    }
    if(!found){
        return nullptr;
    }
    return container_of(found, ZNode, tree);
}

ZNode *znode_offset(ZNode *node, int64_t offset){
    AVLNode *tnode = node ? avl_offset(&node->tree,offset) : nullptr;
    return tnode ? container_of(tnode, ZNode, tree) : nullptr;
}

static void tree_dispose(AVLNode *node){
    if(!node){
        return;
    }

    tree_dispose(node->left);
    tree_dispose(node->right);
    znode_del(container_of(node, ZNode, tree));
}

void zset_clear(ZSet *zset){
    hm_clear(&zset->hmap);
    tree_dispose(zset->root);
    zset->root = nullptr;
}