#pragma once

#include <cstdint>
#include <stddef.h>

struct HNode{
    HNode *next=nullptr;
    uint64_t hcode=0; // hash value
};

struct HTable{
    HNode **table=nullptr; // array of slots
    size_t mask=0; // power of 2 (array size) -1 (allows fast modulo as now it is just a and operation with mask)
    size_t size=0; // number of keys
};

struct HMap{
    HTable newer;
    HTable older;
    size_t migrate_pos=0;
};

const size_t k_max_load_factor = 8;
const size_t k_rehashing_work = 128;

HNode *hm_lookup(HMap *hmap, HNode *key, bool (*eq)(HNode *, HNode *));
void hm_insert(HMap *hmap, HNode *node);
HNode *hm_delete(HMap *hmap, HNode *key, bool (*eq)(HNode *, HNode *));
void hm_clear(HMap *hmap);
size_t hm_size(HMap *hmap);

void hm_foreach(HMap *hmap, bool (*f)(HNode *, void *),void *arg);