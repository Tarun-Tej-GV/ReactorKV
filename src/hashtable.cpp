#include "hashtable.h"
#include <cassert>
#include <cstdlib>

static void h_init(HTable *htab, size_t n){
    assert(n>0 && ((n-1)&n)==0); // only then will n be a power of 2
    htab->table = (HNode**)calloc(n, sizeof(HNode*)); // creates an array of HNode* of size n
    htab->mask=n-1;
    htab->size=0;
}

static void h_insert(HTable *htab, HNode *node){
    size_t pos = node->hcode & htab->mask;
    node->next=htab->table[pos];
    htab->table[pos]=node;
    htab->size++;
}
                                                  // comparator method for 2 nodes      
static HNode **h_lookup(HTable *htab, HNode *key, bool (*eq)(HNode *, HNode *)){
    if(!htab->table){
        return nullptr;
    }
    size_t pos = key->hcode & htab->mask;
    HNode **from = &htab->table[pos];
    for(HNode *curr = *from;curr!=nullptr;curr=*from){
        if(curr->hcode == key->hcode && eq(curr,key)){
            return from;
        }
        from = &curr->next;
    }
    return nullptr;
}

static HNode *h_detach(HTable *htab, HNode **from){
    HNode *node = *from;
    *from = node->next;
    htab->size--;
    return node;
}

static void hm_trigger_rehashing(HMap *hmap){
    hmap->older = hmap->newer;
    h_init(&hmap->newer, (hmap->newer.mask+1)*2);
    hmap->migrate_pos=0;
}

static void hm_help_rehashing(HMap *hmap){
    if(!hmap->older.table){
        return;
    }
    
    size_t nwork=0;
    while(nwork< k_rehashing_work && hmap->older.size>0){
        HNode **from = &hmap->older.table[hmap->migrate_pos];
        if(!*from){
            hmap->migrate_pos++;
            continue;
        }
        h_insert(&hmap->newer,h_detach(&hmap->older, from));
        nwork++;
    }
    if(hmap->older.size==0){
        free(hmap->older.table);
        hmap->older = HTable{};
    }
}

HNode *hm_lookup(HMap *hmap, HNode *key, bool(*eq)(HNode* , HNode*)){
    hm_help_rehashing(hmap);
    HNode **from = h_lookup(&hmap->newer,key, eq);
    if(!from){
        from = h_lookup(&hmap->older, key, eq);
    }
    if(!from) return nullptr;
    return *from;
}

HNode *hm_delete(HMap *hmap, HNode *key, bool (*eq)(HNode*, HNode*)){
    hm_help_rehashing(hmap);
    if(HNode ** from = h_lookup(&hmap->newer,key,eq)){
        return h_detach(&hmap->newer, from);
    }
    if(HNode **from = h_lookup(&hmap->older,key,eq)){
        return h_detach(&hmap->older,from);
    }
    return nullptr;
}

void hm_insert(HMap *hmap, HNode *node){
    if(!hmap->newer.table){
        h_init(&hmap->newer,4);
    }
    h_insert(&hmap->newer,node);
    if(!hmap->older.table){
        size_t sthreshold = (hmap->newer.mask+1)*k_max_load_factor;
        if(hmap->newer.size>=sthreshold){
            hm_trigger_rehashing(hmap);
        }
    }
    hm_help_rehashing(hmap);
}

void hm_clear(HMap *hmap){
    free(hmap->older.table);
    free(hmap->newer.table);
    *hmap = HMap{};    
}

size_t hm_size(HMap *hmap){
    return hmap->newer.size+hmap->older.size;
}

static bool h_foreach(HTable *htab, bool (*f)(HNode *, void *), void *arg){
    if(htab->mask==0){
        return true;
    }
    for(size_t i=0;i<=htab->mask;i++){
        for(HNode *node = htab->table[i]; node !=nullptr; node= node->next){
            if(!f(node,arg)){
                return false;
            }
        }
    }
    return true;
}
void hm_foreach(HMap *hmap, bool (*f)(HNode *, void *),void *arg){
    h_foreach(&hmap->newer, f, arg) && h_foreach(&hmap->older, f, arg);
}