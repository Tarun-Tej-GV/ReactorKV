#pragma once

struct DList{
    DList *next=nullptr;
    DList *prev=nullptr;
};

inline void dlist_detach(DList *node){
    DList *prev = node->prev;
    DList *next = node->next;
    prev->next = next;
    next->prev = prev;
}

inline void dlist_init(DList *node){ // dummy node 
    node->prev = node->next=node;
}

inline bool dlist_empty(DList *node){ // only dummy node
    return node->next==node;
}

inline void dlist_insert_before(DList *target, DList *node){
    DList *prev = target->prev;
    prev->next = node;
    node->prev = prev;
    node->next = target;
    target->prev = node;  
}

