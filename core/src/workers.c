/* SPDX-License-Identifier: MIT */
#include "dns_internal.h"

static void answer_udp(int fd,const struct sockaddr_storage *peer,socklen_t peer_size,
                       const uint8_t *query,size_t query_size,uint8_t *answer,size_t size) {
    if (!query || query_size<12) return;
    if (size>dns_udp_limit(query,query_size)) {
        struct dns_question question;
        if (!dns_question(query,query_size,&question)) {
            uint16_t flags=dns_u16(answer+2)|0x0200;
            memcpy(answer,query,question.end); size=question.end;
            dns_put16(answer+2,flags); memset(answer+6,0,6);
        }
    }
    sendto(fd,answer,size,0,(const struct sockaddr *)peer,peer_size);
}
/* Only the listener changes the size of the pool. The four permanent slots
 * retain ownership of probes, route maintenance and recovery. */
int pool_start(struct worker_pool *pool,unsigned i) {
    struct dns_worker *w=&pool->workers[i];
    *w=(struct dns_worker){.number=i,.pool=pool};
    w->config=clone_config(pool->seed ? pool->seed : pool->root);
    if (!w->config) return -1;
    w->frame=malloc(DNS_MAX_PACKET+2);
    if (!w->frame) { free_clone(w->config); return -1; }
    w->config->shared=pool->root;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    int rc=pthread_attr_setstacksize(&attr,256*1024);
    if (!rc) rc=pthread_create(&w->thread,&attr,worker_run,w);
    pthread_attr_destroy(&attr);
    if (rc) { free(w->frame); free_clone(w->config); }
    return rc;
}

/* A follower owns a reference. The owner publishes completed_ms before done.
 * Do not turn time spent waiting on another exchange into runnable demand. */
static uint64_t ready_at(const struct dns_job *j) {
    if (j->waiting) return atomic_load(&j->waiting->done) ? j->waiting->completed_ms : UINT64_MAX;
    return j->resume_at>j->queued_at ? j->resume_at : j->queued_at;
}

/* A wire variant can reuse a cached PTR failure, but may need its own
 * exchange after the owner completes. Keep it under the normal PTR limit. */
static bool ptr_variant(const struct dns_job *j) {
    return j->priority==JOB_PTR && j->waiting && j->waiting->ptr_key_size &&
           !flight_exact(j->waiting,j->query,j->size);
}

struct queue_demand {
    unsigned ready,waiting,ptr,ptr_queued;
    uint64_t age,ptr_age;
};

static struct queue_demand demand(struct worker_pool *p,uint64_t now) {
    struct queue_demand d={0};
    for (size_t i=0;i<p->count;i++) {
        struct dns_job *j=&p->jobs[i];
        if (j->probe) continue;
        if (j->priority==JOB_PTR) {
            d.ptr_queued++;
            uint64_t age=now-j->queued_at;
            if (age>d.ptr_age) d.ptr_age=age;
        }
        uint64_t at=ready_at(j);
        if (at>now) { d.waiting++; continue; }
        /* Followers can consume the completed reply without external I/O. */
        if (j->waiting && !ptr_variant(j)) continue;
        d.ready++;
        if (now-at>d.age) d.age=now-at;
        if (j->priority==JOB_PTR) d.ptr++;
    }
    return d;
}

void pool_snapshot(struct worker_pool *p,struct json_object *result) {
    struct json_object *o=json_object_new_object();
    pthread_mutex_lock(&p->mutex);
    struct queue_demand d=demand(p,dns_now_ms());
    json_number(o,"ready",d.ready);
    json_number(o,"waiting",d.waiting);
    json_number(o,"ptr_queued",d.ptr_queued);
    json_number(o,"ptr_ready",d.ptr);
    json_number(o,"ptr_oldest_ms",d.ptr_age);
    json_number(o,"ptr_busy",p->active_ptr);
    json_number(o,"workers",p->live);
    json_number(o,"peak",p->peak);
    json_number(o,"busy",p->active_normal+p->active_ai);
    json_number(o,"expansions",p->expansions);
    if (p->expansions) {
        json_number(o,"last_growth_us",p->last_growth_us);
        json_number(o,"max_growth_us",p->max_growth_us);
    }
    json_number(o,"udp_received",p->received[0]);
    json_number(o,"udp_timestamped",p->timestamped[0]);
    json_number(o,"tcp_received",p->received[1]);
    json_number(o,"tcp_timestamped",p->timestamped[1]);
    json_number(o,"prequeue_samples",p->prequeue_samples);
    if (p->prequeue_samples) {
        json_number(o,"max_prequeue_us",p->max_prequeue_us);
        json_number(o,"max_socket_us",p->max_socket_us);
    }
    json_number(o,"max_ready",p->max_ready);
    json_number(o,"oldest_ms",d.age);
    json_number(o,"max_ms",p->max_wait);
    json_number(o,"mean_us",p->dispatched ? p->wait_total*1000/p->dispatched : 0);
    json_number(o,"rejected",p->rejected);
    pthread_mutex_unlock(&p->mutex);
    json_object_object_add(result,"worker_pool",o);
}

/* Read procfs only on demand, at most once per second, outside the queue lock. */
static unsigned resource_limit(struct worker_pool *p) {
    unsigned long available=0;
    FILE *f=fopen("/proc/meminfo","r");
    if (f) {
        char line[128];
        while (fgets(line,sizeof(line),f))
            if (sscanf(line,"MemAvailable: %lu",&available)==1) break;
        fclose(f);
    }
    unsigned cap=available>=65536 ? WORKER_MAX : available>=32768 ? 8 : available>=16384 ? 6 : WORKER_COUNT;
    f=fopen("/proc/stat","r");
    if (f) {
        unsigned long long user,nice,sys,idle,io,irq,soft,steal;
        if (fscanf(f,"cpu %llu %llu %llu %llu %llu %llu %llu %llu",
                   &user,&nice,&sys,&idle,&io,&irq,&soft,&steal)==8) {
            uint64_t total=user+nice+sys+idle+io+irq+soft+steal;
            if (p->cpu_ticks && total>p->cpu_ticks && idle>=p->idle_ticks &&
                (idle-p->idle_ticks)*10<total-p->cpu_ticks) cap=WORKER_COUNT;
            p->cpu_ticks=total;
            p->idle_ticks=idle;
        }
        fclose(f);
    }
    return cap;
}

uint64_t clock_us(clockid_t clock) {
    struct timespec ts;
    clock_gettime(clock,&ts);
    return (uint64_t)ts.tv_sec*1000000+ts.tv_nsec/1000;
}

static int adjust_pool(struct worker_pool *p,int wait) {
    pthread_mutex_lock(&p->mutex);
    uint64_t now=dns_now_ms();
    struct queue_demand d=demand(p,now);
    unsigned ready=d.ready;
    uint64_t age=d.age;
    if (ready>p->max_ready) p->max_ready=ready;
    unsigned busy=p->active_normal+p->active_ai;
    if (ready>=4 || age>=5 || busy>=WORKER_COUNT) p->shrink_at=now+30000;
    if (p->live>WORKER_COUNT) {
        struct dns_worker *last=&p->workers[p->live-1];
        if (last->exited) {
            p->live--;
            p->normal_limit=p->live-p->reserve_ai;
            pthread_mutex_unlock(&p->mutex);
            pthread_join(last->thread,NULL);
            free_clone(last->config);
            return wait;
        } else if (!last->retire && !p->count && busy<WORKER_COUNT && now>=p->shrink_at) {
            last->retire=true;
            pthread_cond_broadcast(&p->ready);
        }
    }
    if (!ready || !p->seed || p->live>=WORKER_MAX || now<p->next_check ||
        atomic_load(&recovery_pending) || p->workers[p->live-1].retire) goto done;
    unsigned target=ready>=16 || age>=50 ? WORKER_MAX : ready>=8 || age>=20 ? 8 :
                    ready>=4 && age>=5 ? 6 : WORKER_COUNT;
    /* Avoid growing to twelve for one queued reverse lookup. */
    if (d.ptr==ready) {
        unsigned needed=2*(p->active_ptr+ready);
        if (needed<busy+ready) needed=busy+ready;
        if (target>needed) target=needed;
    }
    if (target>p->live) {
        pthread_mutex_unlock(&p->mutex);
        if (network_unavailable(p->root,now)) return wait;
        if (now>=p->resource_at) {
            p->resource_limit=resource_limit(p);
            p->resource_at=now+1000;
        }
        pthread_mutex_lock(&p->mutex);
        if (!p->count) goto done;
        if (target>p->resource_limit) target=p->resource_limit;
        unsigned old=p->live;
        uint64_t begin_us=clock_us(CLOCK_MONOTONIC);
        while (p->live<target) {
            if (pool_start(p,p->live)) { p->next_check=now+1000; break; }
            p->live++;
        }
        if (old<p->live) {
            p->normal_limit=p->live-p->reserve_ai;
            if (p->live>p->peak) p->peak=p->live;
            p->expansions++;
            uint64_t end_us=clock_us(CLOCK_MONOTONIC);
            p->last_growth_us=end_us-begin_us;
            if (p->last_growth_us>p->max_growth_us) p->max_growth_us=p->last_growth_us;
            network_pool_growth(end_us/1000,p->last_growth_us);
            pthread_cond_broadcast(&p->ready);
        }
    }
    if (p->live<WORKER_MAX && (!p->resource_at || p->live<p->resource_limit || now>=p->resource_at) && wait>5) wait=5;
done:
    pthread_mutex_unlock(&p->mutex);
    return wait;
}

/* Admission happens after framing, before a worker can block on network I/O.
 * Reserve queue space for AI and leave one worker free for latency-sensitive work. */
bool enqueue(struct worker_pool *pool,struct dns_job job) {
    uint8_t ptr_key[PTR_KEY_CAP];
    size_t key_size=0;
    if (job.share_ptr && !job.resume_at) {
        struct dns_question q;
        if (!dns_question(job.query,job.size,&q))
            key_size=cache_ptr_key(&q,job.query,job.size,ptr_key);
    }
    pthread_mutex_lock(&pool->mutex);
    size_t limit=job.priority==JOB_PTR ? JOB_LIMIT/2 : (job.priority==JOB_AI || !pool->reserve_ai) ? JOB_LIMIT : JOB_LIMIT-16;
    size_t budget=job.priority==JOB_AI ? QUEUE_BYTES : QUEUE_BYTES-65536;
    bool accepted=pool->count<limit && !pool->shutdown && pool->bytes+job.size<=budget;
    if (accepted && job.resume_at) {
        accepted=pool->waiting_count<64 && job.size<=65536-pool->waiting_bytes;
        if (accepted) {
            pool->waiting_count++;
            pool->waiting_bytes+=job.size;
        }
    }
    if (accepted) {
        /* AI joins after its route/circuit checks in resolve(). The other
         * clients must join here, even when the PTR slots are already busy. */
        if (!job.probe && !job.resume_at && job.priority!=JOB_AI && job.size>=12) {
            bool owner;
            pthread_mutex_lock(&cache_lock);
            struct dns_flight *f=flight_join(0,pool->root->generation,job.query,job.size,ptr_key,key_size,&owner);
            if (owner) job.owner=f;
            else job.waiting=f;
            pthread_mutex_unlock(&cache_lock);
        }
        if (!job.probe && !job.queued_at) pool->received[!!job.tcp]++;
        if (job.received_us && !job.queued_at) {
            uint64_t now=clock_us(CLOCK_REALTIME);
            if (now>=job.received_us && now-job.received_us>=job.socket_us) {
                job.prequeue_us=now-job.received_us;
                pool->prequeue_samples++;
                pool->timestamped[!!job.tcp]++;
                if (job.socket_us>pool->max_socket_us) pool->max_socket_us=job.socket_us;
                if (job.prequeue_us>pool->max_prequeue_us) pool->max_prequeue_us=job.prequeue_us;
            } else job.received_us=0;
        }
        pool->bytes+=job.size;
        job.queued_at=dns_now_ms();
        pool->jobs[pool->count++]=job;
        pthread_cond_broadcast(&pool->ready);
    } else if (!job.probe) pool->rejected++;
    pthread_mutex_unlock(&pool->mutex);
    return accepted;
}

static void release_slot(struct worker_pool *pool,struct dns_job *job,
                         struct configuration *config,const uint8_t *answer,size_t length) {
    pthread_mutex_lock(&pool->mutex);
    if (job->owner) {
        pthread_mutex_lock(&cache_lock);
        flight_finish(job->owner,answer,length,config->last_path,config->last_origin,config->last_upstream);
        pthread_mutex_unlock(&cache_lock);
        job->owner=NULL;
    }
    if (job->priority==JOB_PTR) pool->active_ptr--;
    if (job->priority!=JOB_AI) pool->active_normal--;
    else pool->active_ai--;
    pthread_cond_broadcast(&pool->ready);
    pthread_mutex_unlock(&pool->mutex);
}

/* Caller holds pool->mutex. Ownership of the packet and any flight reference
 * transfers to exactly one consumer (worker or listener). */
static struct dns_job take_job(struct worker_pool *pool,size_t selected) {
    struct dns_job job=pool->jobs[selected];
    pool->bytes-=job.size;
    uint64_t now=dns_now_ms();
    uint64_t at=ready_at(&job);
    if (at>now) at=now;
    if (at<job.queued_at) at=job.queued_at;
    job.queue_ms+=now-at;
    job.deferred_ms+=at-job.queued_at;
    if (!job.probe) {
        pool->dispatched++;
        pool->wait_total+=now-at;
        if (now-at>pool->max_wait) pool->max_wait=now-at;
    }
    if (job.resume_at) {
        pool->waiting_count--;
        pool->waiting_bytes-=job.size;
        job.resume_at=0;
    }
    pool->count--;
    if (selected<pool->count)
        memmove(&pool->jobs[selected],&pool->jobs[selected+1],(pool->count-selected)*sizeof(job));
    return job;
}

static size_t next_job(struct worker_pool *pool,unsigned worker,uint64_t now,uint64_t *wait) {
    size_t selected=pool->count,probe=pool->count,ai=pool->count,borrow=pool->count;
    /* Lend up to half of the live workers; the other half serves forward
     * lookups, including the dedicated AI slot when enabled. */
    unsigned ptr_limit=pool->live/2;
    for (size_t i=0;i<pool->count;i++) {
        struct dns_job *job=&pool->jobs[i];
        if (job->waiting) {
            if (!atomic_load(&job->waiting->done)) continue;
            if (!ptr_variant(job)) return i;
        }
        if (job->resume_at>now) {
            if (job->resume_at-now<*wait) *wait=job->resume_at-now;
            continue;
        }
        if (job->priority==JOB_AI) {
            if (ai==pool->count) ai=i;
            continue;
        }
        if (pool->active_normal>=pool->normal_limit) continue;
        if (job->probe) {
            if (probe==pool->count && (job->pool*64+job->index)%WORKER_COUNT==worker &&
                pool->active_normal+pool->active_ai+1<pool->live) probe=i;
            continue;
        }
        if (job->priority==JOB_PTR && pool->active_ptr>=ptr_limit) continue;
        if (job->priority==JOB_PTR && pool->active_ptr>=PTR_BASE) {
            if (borrow==pool->count) borrow=i;
        } else if (selected==pool->count) selected=i;
    }
    if (ai<pool->count) return ai;
    if (selected<pool->count) return selected;
    return borrow<pool->count ? borrow : probe;
}

static void tcp_watch(struct tcp_inputs *inputs,struct tcp_peer peer) {
    if (inputs->count==TCP_INPUTS) { close(peer.fd); return; }
    inputs->slots[inputs->count++]=(struct tcp_input){
        .peer=peer,.expires=dns_now_ms()+(peer.queries ? 200 : 2000)
    };
}

void tcp_remove(struct tcp_inputs *inputs,size_t i,bool handed_off) {
    struct tcp_input *in=&inputs->slots[i];
    inputs->bytes-=in->size;
    if (!handed_off) { close(in->peer.fd); free(in->data); }
    inputs->slots[i]=inputs->slots[--inputs->count];
}

/* 0 waits for more bytes, 1 hands a complete frame to the dispatcher. */
/* For TCP use the timestamp of the read completing the length-prefixed
 * frame. Time spent waiting for the client to send its tail is not backlog. */
static ssize_t receive_timestamped(int fd,void *buf,size_t size,int flags,
                                   struct sockaddr_storage *peer,socklen_t *peer_size,uint64_t *received_us,uint64_t *socket_us) {
    struct iovec vec={buf,size};
    union { struct cmsghdr align; char data[CMSG_SPACE(sizeof(struct timespec))]; } control;
    struct msghdr msg={.msg_iov=&vec,.msg_iovlen=1,.msg_control=control.data,
                       .msg_controllen=sizeof(control.data),.msg_name=peer,.msg_namelen=peer_size ? *peer_size : 0};
    ssize_t n=recvmsg(fd,&msg,flags);
    if (n<=0) return n;
    if (peer_size) *peer_size=msg.msg_namelen;
    *received_us=0;
    struct cmsghdr *c=CMSG_FIRSTHDR(&msg);
    if (c && c->cmsg_level==SOL_SOCKET && c->cmsg_type==SO_TIMESTAMPNS &&
        c->cmsg_len>=CMSG_LEN(sizeof(struct timespec))) {
        struct timespec ts;
        memcpy(&ts,CMSG_DATA(c),sizeof(ts));
        uint64_t stamp=(uint64_t)ts.tv_sec*1000000+ts.tv_nsec/1000;
        uint64_t now=clock_us(CLOCK_REALTIME);
        if (stamp && now>=stamp) {
            *received_us=stamp;
            *socket_us=now-stamp;
        }
    }
    return n;
}

static int tcp_read_frame(struct tcp_inputs *inputs,struct tcp_input *in) {
    for (;;) {
        uint8_t *p=in->data ? in->data : in->header;
        size_t left=(in->data ? in->size : 2)-in->used;
        ssize_t n=receive_timestamped(in->peer.fd,p+in->used,left,MSG_DONTWAIT,NULL,NULL,&in->received_us,&in->socket_us);
        if (n<0 && errno==EINTR) continue;
        if (n<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) return 0;
        if (n<=0) return -1;
        if (!in->started) {
            in->started=dns_now_ms();
            /* The short keep-alive timeout applies only between frames. */
            in->expires=in->started+2000;
        }
        in->used+=(size_t)n;
        if ((size_t)n<left) continue;
        if (in->data) return 1;
        size_t size=dns_u16(in->header);
        if (size<12 || size>TCP_BUFFER_LIMIT-inputs->bytes || !(in->data=malloc(size))) return -1;
        inputs->bytes+=size;
        in->size=size;
        in->used=0;
    }
}

static int tcp_flush(struct tcp_inputs *inputs,struct tcp_input *in) {
    ssize_t n=send(in->peer.fd,in->data+in->used,in->size-in->used,MSG_DONTWAIT|MSG_NOSIGNAL);
    if (n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK)) return 0;
    if (n<=0) return -1;
    in->used+=(size_t)n;
    if (in->used<in->size) return 0;
    if (++in->peer.queries>=16 || dns_now_ms()>=in->peer.deadline) return -1;
    inputs->bytes-=in->size;
    free(in->data);
    struct tcp_peer peer=in->peer;
    *in=(struct tcp_input){.peer=peer,.expires=dns_now_ms()+200};
    return 0;
}

static void tcp_dispatch(struct tcp_inputs *inputs,size_t i,struct worker_pool *pool,uint8_t *answer) {
    struct tcp_input *in=&inputs->slots[i];
    if (in->writing) {
        if (tcp_flush(inputs,in)<0) tcp_remove(inputs,i,false);
        return;
    }
    int result=tcp_read_frame(inputs,in);
    if (result<=0) {
        if (result<0) tcp_remove(inputs,i,false);
        return;
    }
    struct dns_job job={.tcp=true,.fd=in->peer.fd,.tcp_queries=in->peer.queries,
        .tcp_deadline=in->peer.deadline,.started=in->started,.received_us=in->received_us,.socket_us=in->socket_us,.query=in->data,.size=in->size};
    job.peer_size=sizeof(job.peer);
    if (getpeername(job.fd,(struct sockaddr *)&job.peer,&job.peer_size)) {
        tcp_remove(inputs,i,false);
        return;
    }
    size_t length=fast_local(pool->root,pool->hosts,&job,answer);
    if (!length) {
        bool accepted=enqueue(pool,job);
        tcp_remove(inputs,i,accepted);
        return;
    }
    /* A blocked local reader must not stall the UDP listener or other clients. */
    size_t size=length+2;
    if (size>TCP_BUFFER_LIMIT-inputs->bytes+in->size) { tcp_remove(inputs,i,false); return; }
    uint8_t *data=realloc(in->data,size);
    if (!data) { tcp_remove(inputs,i,false); return; }
    inputs->bytes=inputs->bytes-in->size+size;
    in->data=data;
    in->size=size;
    in->used=0;
    in->writing=true;
    in->expires=dns_now_ms()+2000;
    dns_put16(data,(uint16_t)length);
    memcpy(data+2,answer,length);
    if (tcp_flush(inputs,in)<0) tcp_remove(inputs,i,false);
}

/* All workers may be in I/O. Enforce the original client deadline on
 * the listener too, without starting an exchange or blocking on a TCP peer. */
static int drain_ai_deadlines(struct worker_pool *pool,struct tcp_inputs *inputs,uint8_t *answer) {
    for (;;) {
        pthread_mutex_lock(&pool->mutex);
        /* Workers may requeue a follower while poll is already asleep. */
        int wait=pool->active_ai ? 20 : 100;
        uint64_t now=dns_now_ms();
        size_t i=0;
        for (;i<pool->count;i++) {
            struct dns_job *j=&pool->jobs[i];
            if (j->priority!=JOB_AI || j->probe) continue;
            /* All workers may be serving distinct questions. Pin the running
             * exchange before it finishes, even for zero-TTL and NODATA.
             * Never create an owner here. resolve/expire recheck generation. */
            if (pool->active_ai && j->ai_profile && !j->waiting && !j->resume_at) {
                pthread_mutex_lock(&cache_lock);
                j->waiting=flight_join(j->ai_profile,pool->root->generation,j->query,j->size,NULL,0,NULL);
                pthread_mutex_unlock(&cache_lock);
            }
            /* Let a completed owner publish its result before reaping waiters. */
            uint64_t due=ai_deadline(j->started,j->waiting!=NULL);
            if (due<=now) break;
            if (due-now<(uint64_t)wait) wait=(int)(due-now);
        }
        if (i==pool->count) {
            pthread_mutex_unlock(&pool->mutex);
            return wait;
        }
        struct dns_job job=take_job(pool,i);
        pthread_mutex_unlock(&pool->mutex);
        network_wait_result(false,NULL,job.queue_ms,job.deferred_ms,job.started,&job);
        size_t length=expire_ai(pool->root,pool->hosts,&job,answer);
        if (!job.tcp) {
            answer_udp(job.fd,&job.peer,job.peer_size,job.query,job.size,answer,length);
        } else {
            size_t bytes=length+2;
            uint8_t *buf=inputs->count<TCP_INPUTS && bytes<=TCP_BUFFER_LIMIT-inputs->bytes ?
                malloc(bytes) : NULL;
            if (!buf) close(job.fd);
            else {
                dns_put16(buf,(uint16_t)length);
                memcpy(buf+2,answer,length);
                size_t index=inputs->count++;
                struct tcp_input *in=&inputs->slots[index];
                *in=(struct tcp_input){.peer={job.fd,job.tcp_queries,job.tcp_deadline},
                     .expires=now+2000,.data=buf,.size=bytes,.writing=true};
                inputs->bytes+=bytes;
                if (tcp_flush(inputs,in)<0) tcp_remove(inputs,index,false);
            }
        }
        free(job.query);
    }
}

void receive_clients(struct worker_pool *pool,struct tcp_inputs *inputs,int udp,int tcp,
                            uint8_t *query,uint8_t *answer) {
    int wait=adjust_pool(pool,drain_ai_deadlines(pool,inputs,answer));
    struct pollfd ready[3+TCP_INPUTS]={{udp,POLLIN,0},{tcp,POLLIN,0},{pool->reuse[0],POLLIN,0}};
    for (size_t i=0;i<inputs->count;i++) {
        struct tcp_input *in=&inputs->slots[i];
        ready[3+i]=(struct pollfd){in->peer.fd,in->writing ? POLLOUT : POLLIN,0};
    }
    if (poll(ready,3+inputs->count,wait)<0) return;
    uint64_t now=dns_now_ms();
    for (size_t i=inputs->count;i--;) {
        if (now>=inputs->slots[i].expires) tcp_remove(inputs,i,false);
        else if (ready[3+i].revents) tcp_dispatch(inputs,i,pool,answer);
    }
    if (ready[2].revents&POLLIN) {
        struct tcp_peer peer;
        while (recv(pool->reuse[0],&peer,sizeof(peer),0)==sizeof(peer)) tcp_watch(inputs,peer);
    }
    if (ready[1].revents&POLLIN) {
        int fd=accept(tcp,NULL,NULL);
        if (fd>=0) {
            int timestamps=1;
            setsockopt(fd,SOL_SOCKET,SO_TIMESTAMPNS,&timestamps,sizeof(timestamps));
            struct timeval timeout={2,0};
            setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
            tcp_watch(inputs,(struct tcp_peer){fd,0,now+8000});
        }
    }
    if (ready[0].revents&POLLIN) {
        struct dns_job job={.fd=udp,.peer_size=sizeof(job.peer),.query=query,.started=now};
        ssize_t n=receive_timestamped(udp,query,DNS_MAX_PACKET,0,&job.peer,&job.peer_size,&job.received_us,&job.socket_us);
        if (n<12) return;
        job.size=(size_t)n;
        size_t length=fast_local(pool->root,pool->hosts,&job,answer);
        if (length) {
            answer_udp(udp,&job.peer,job.peer_size,query,job.size,answer,length);
            return;
        }
        job.query=malloc(job.size);
        if (!job.query) return;
        memcpy(job.query,query,job.size);
        if (!enqueue(pool,job)) free(job.query);
    }
}


static void publish_probe(struct configuration *c,struct upstream *server,unsigned pool,size_t index,bool ok,bool positive) {
    struct configuration *root=shared_config(c);
    struct upstream *target=pool==0 ? &root->upstreams[index] : pool==1 ? &root->fallbacks[index] : &root->gateways[index];
    pthread_mutex_lock(&health_lock);
    record_health(&target->health,&server->health);
    watchdog_sample(&target->health,ok,dns_now_ms());
    if (pool<2 && upstream_dnssec_status(&target->health,dns_now_ms())==DNSSEC_REJECTED)
        ok=positive=false;
    observe_network(server,pool==2);
    bool report=record_probe(&target->health,&server->health);
    if (ok) {
        if (pool<2 && positive && root->search.down) {
            recovery_clear(&root->search);
            root->search.winner=pool ? root->upstream_count+index : index;
            root->search.prefer_until=dns_now_ms()+15000;
        }
        root->retry_after=0;
        root->recovery_cursor=0;
        root->previous_profile_failure=false;
    }
    if (pool<2 && root->profiles) {
        for (size_t i=0;i<root->group_server_count;i++) {
            struct group_health *entry=&root->group_servers[i];
            if (!entry->default_probe || strcmp(entry->url,server->url)) continue;
            record_health(&entry->status,&server->health);
            entry->status.dnssec=target->health.dnssec;
            entry->status.dnssec_until=target->health.dnssec_until;
            entry->status.dnssec_retry=target->health.dnssec_retry;
            record_probe(&entry->status,&server->health);
            if (!server->health.failed && entry->retry_after!=UINT64_MAX) entry->retry_after=0;
            named_sample(root,i,true);
        }
    }
    select_server(root,pool,index,dns_now_ms());
    pthread_mutex_unlock(&health_lock);
    if (report) log_probe(server,pool==2 ? "gateway" : pool ? "reserve" : "primary",index);
}
/* Refresh one previously served stale question in place of the ordinary
 * scheduled probe. Never send it to another group or to the default pool. */
static void probe_group(struct configuration *config,struct host_table *hosts,
                        struct upstream *server,uint64_t revision,bool named,uint8_t *answer) {
    struct configuration *root=shared_config(config);
    uint8_t question[512];
    size_t size=0,length=0;
    unsigned profile=0;
    uint64_t generation=0;
    if (server->public_only) {
        pthread_rwlock_rdlock(&hosts_lock);
        pthread_mutex_lock(&cache_lock);
        generation=root->generation;
        for (unsigned i=1;i<DNS_AI_PROFILE_COUNT;i++) {
            if (!hosts->ai_routes[i] || strcmp(hosts->ai_routes[i],server->url)) continue;
            size=cache_refresh_ai(&root->cache,i,question,cache_now());
            if (size) { profile=i; break; }
        }
        pthread_mutex_unlock(&cache_lock);
        pthread_rwlock_unlock(&hosts_lock);
    }
    if (!size) size=dns_make_question(question,"example.com",1,0);
    uint64_t deadline=dns_now_ms()+3000;
    int rc=group_server_exchange(config,server,revision,question,size,answer,&length,deadline,NULL,false,false);
    if (!rc && named && !server->public_only) profile_dnssec_refresh(config,server,true,deadline);
    /* A transport-only outage with no spare can recover on the existing
     * health probe. A generic lookup must never clear a service verdict. */
    if (server->public_only && !rc && !(answer[3]&15) && dns_u16(answer+6)) {
        pthread_rwlock_rdlock(&hosts_lock);
        pthread_mutex_lock(&cache_lock);
        if (generation==root->generation) {
            for (unsigned i=1;i<DNS_AI_PROFILE_COUNT;i++) {
                if (!hosts->ai_routes[i] || strcmp(hosts->ai_routes[i],server->url) ||
                    (profile && profile!=i)) continue;
                bool spare=false;
                for (unsigned j=0;j<AI_STANDBYS;j++)
                    if (hosts->ai_standby_until[i][j]>time(NULL) &&
                        !ai_blocked(&circuits[i].reserve[j],dns_now_ms())) spare=true;
                if (!spare && !ai_unstable(&circuits[i].recent,dns_now_ms())) {
                    circuits[i].primary=(struct ai_circuit){0};
                    circuits[i].retry_at=0;
                }
            }
        }
        pthread_mutex_unlock(&cache_lock);
        pthread_rwlock_unlock(&hosts_lock);
    }
    if (!profile || (rc && rc!=UPSTREAM_DNS_ERROR)) return;
    if (rc==UPSTREAM_DNS_ERROR && ((answer[3]&15)==5 || temporary_reply(answer,length))) return;
    pthread_mutex_lock(&cache_lock);
    time_t now=cache_now();
    if (generation==root->generation &&
        !cache_get(&root->cache,question,size,answer,&length,now)) {
        cache_forget(&root->cache,question,size);
        if (!rc && cache_store(&root->cache,question,size,answer,length,now,root->max_ttl)>0) {
            cache_set_trace(&root->cache,question,size,"group",server->url);
            cache_mark_ai(&root->cache,question,size,profile);
        }
    }
    pthread_mutex_unlock(&cache_lock);
}
/* The recovery pass already probes the affected profile. Do not let
 * the periodic timer duplicate the sweep or occupy the two other workers. */
static bool recovery_probe_busy(struct configuration *root,const struct dns_job *job) {
    if (job->pool==2) return false;
    pthread_mutex_lock(&health_lock);
    uint64_t now=dns_now_ms();
    bool skip=false;
    if (job->pool<2) {
        skip=root->search.token || now<root->search.prefer_until;
    } else if (job->group_revision==root->group_revision && job->index<root->group_server_count &&
               root->group_servers[job->index].named && !root->group_servers[job->index].public_only) {
        for (struct named_profile *p=root->profiles;p && !skip;p=p->next) {
            if (!p->search.token && now>=p->search.prefer_until) continue;
            for (unsigned j=0;j<2;j++)
                for (size_t i=0;i<p->pool[j].count;i++)
                    if (p->pool[j].index[i]==job->index) skip=true;
        }
    }
    pthread_mutex_unlock(&health_lock);
    return skip;
}

void *worker_run(void *opaque) {
    struct dns_worker *worker=opaque;
    struct worker_pool *pool=worker->pool;
    struct configuration *config=worker->config,*root=pool->root;
    /* Send the TCP length with its payload. Separate small sends can leave
     * the payload waiting for a delayed ACK on a reused connection. */
    uint8_t *frame=worker->frame;
    uint8_t *answer=frame+2;
    uint64_t next_idle_check=dns_now_ms()+250,next_spare_check=0,next_recovery=0;
    for (;;) {
        pthread_mutex_lock(&pool->mutex);
        size_t selected=0;
        for (;;) {
            if (worker->retire) {
                worker->exited=true;
                pthread_mutex_unlock(&pool->mutex);
                free(frame);
                return NULL;
            }
            uint64_t now=dns_now_ms(),wait=250;
            /* Broadcasts can indefinitely postpone the normal idle wakeup.
             * Only the owning worker frees expired sessions. Keep network
             * maintenance off the busy path and outside the queue lock. */
            if (now>=next_idle_check) {
                pthread_mutex_unlock(&pool->mutex);
                maintain_connections(config, false);
                if (!worker->number) maintain_routes(false);
                next_idle_check=now+250;
                pthread_mutex_lock(&pool->mutex);
                continue;
            }
            wait=next_idle_check-now;
            selected=next_job(pool,worker->number,now,&wait);
            if (worker->number<2 && !pool->shutdown && atomic_load(&recovery_pending) &&
                pool->active_normal<pool->normal_limit &&
                (selected==pool->count || pool->jobs[selected].probe)) {
                if (now>=next_recovery) {
                    pool->active_normal++;
                    pthread_mutex_unlock(&pool->mutex);
                    bool ran=recovery_step(config,answer);
                    next_recovery=ran ? 0 : now+20;
                    pthread_mutex_lock(&pool->mutex);
                    pool->active_normal--;
                    pthread_cond_broadcast(&pool->ready);
                    continue;
                }
                if (wait>next_recovery-now) wait=next_recovery-now;
            }
            if (selected<pool->count || pool->shutdown) break;
            if (worker->number==3 && !pool->count && pool->active_normal<WORKER_COUNT-1 && !stopping && now>=next_spare_check) {
                pool->active_normal++;
                pthread_mutex_unlock(&pool->mutex);
                prepare_spare(config,pool->hosts,answer);
                next_spare_check=dns_now_ms()+500;
                pthread_mutex_lock(&pool->mutex);
                pool->active_normal--;
                pthread_cond_broadcast(&pool->ready);
                continue;
            }
            struct timespec wake;
            clock_gettime(CLOCK_MONOTONIC,&wake);
            wake.tv_nsec+=(long)wait*1000000;
            if (wake.tv_nsec>=1000000000) { wake.tv_nsec-=1000000000; wake.tv_sec++; }
            int result=pthread_cond_timedwait(&pool->ready,&pool->mutex,&wake);
            if (result==ETIMEDOUT) {
                pthread_mutex_unlock(&pool->mutex);
                maintain_connections(config, true);
                if (!worker->number) maintain_routes(false);
                next_idle_check=dns_now_ms()+250;
                pthread_mutex_lock(&pool->mutex);
            }
        }
        if (pool->shutdown && !pool->count) { pthread_mutex_unlock(&pool->mutex); break; }
        struct dns_job job=take_job(pool,selected);
        if (job.priority==JOB_PTR) pool->active_ptr++;
        if (job.priority!=JOB_AI) pool->active_normal++;
        else pool->active_ai++;
        pthread_mutex_unlock(&pool->mutex);
        if (job.probe) {
            if (recovery_probe_busy(root,&job)) {
                release_slot(pool,&job,config,NULL,0);
                continue;
            }
            if (job.group_revision) {
                struct upstream group;
                bool named=false;
                pthread_mutex_lock(&health_lock);
                bool ready=root->group_revision==job.group_revision && job.index<root->group_server_count &&
                           !upstream_init(&group,root->group_servers[job.index].url);
                if (ready) {
                    group.public_only=root->group_servers[job.index].public_only;
                    named=root->group_servers[job.index].named;
                    group.short_idle=group.public_only || named;
                }
                pthread_mutex_unlock(&health_lock);
                if (!ready) {
                    release_slot(pool,&job,config,NULL,0);
                    continue;
                }
                network_set_probe_start(worker->number,dns_now_ms());
                struct upstream *server=&group;
                if (group.short_idle && !group.public_only) {
                    struct upstream *reuse=take_route(group.url,false);
                    if (reuse) server=reuse;
                }
                probe_group(config,pool->hosts,server,job.group_revision,named,answer);
                if (server!=&group) return_route(server);
                else if (server->short_idle && (server->tls || server->quic)) {
                    struct upstream *warm=malloc(sizeof(*warm));
                    if (warm) {
                        *warm=*server;
                        warm->short_idle=!server->public_only || ai_short_idle(server);
                        return_route(warm);
                    } else upstream_free(server);
                } else upstream_free(server);
            } else {
                struct upstream *server=job.pool==0 ? &config->upstreams[job.index] :
                                        job.pool==1 ? &config->fallbacks[job.index] : &config->gateways[job.index];
                network_set_probe_start(worker->number,dns_now_ms());
                uint8_t question[512]; size_t size=dns_make_question(question,"example.com",1,0),length=0;
                struct bootstrap_servers boot={config->bootstrap_addresses,config->bootstrap_count};
                bool warm=job.pool==1 && shared_dot(config,server);
                if (warm) take_reserve_dot(server);
                uint64_t deadline=dns_now_ms()+3000;
                int rc=upstream_exchange(server,&boot,*config->cafile ? config->cafile : NULL,
                                  question,size,answer,&length,deadline);
                if (!rc && job.pool<2) profile_dnssec_refresh(config,server,false,deadline);
                publish_probe(config,server,job.pool,job.index,rc==0,
                              !rc && length>=12 && !(answer[3]&15) && dns_u16(answer+6));
                if (warm) park_reserve_dot(server);
            }
            network_set_probe_start(worker->number,0);
            release_slot(pool,&job,config,NULL,0);
            continue;
        }
        size_t response_size=0;
        if (!job.started) job.started=dns_now_ms();
        bool logging=atomic_load(&root->telemetry->logging);
        int result=resolve(config,pool->hosts,job.query,job.size,answer,DNS_MAX_PACKET,&response_size,
                           job.started,job.queue_ms,&job.resume_at,logging,&job.waiting);
        if (result==GROUP_DEFERRED && job.resume_at && enqueue(pool,job)) {
            job.owner=NULL; /* still owned by the queued job */
            release_slot(pool,&job,config,NULL,0);
            continue;
        }
        network_wait_result(config->ordinary_wait,config->stale_status,job.queue_ms,job.deferred_ms,job.started,&job);
        bool waited_for_reply=!result && (config->shared_reply ||
            (job.waiting && job.deferred_ms && !strcmp(config->last_path,"cache")));
        if (job.waiting) {
            pthread_mutex_lock(&cache_lock);
            flight_release(job.waiting);
            job.waiting=NULL;
            pthread_mutex_unlock(&cache_lock);
        }
        if (result) {
            struct dns_question q;
            if (dns_question(job.query,job.size,&q)) {
                memset(answer,0,12); dns_put16(answer,dns_u16(job.query));
                dns_put16(answer+2,0x8081|(dns_u16(job.query+2)&0x0110));
                response_size=12;
            } else {
                memcpy(answer,job.query,q.end); response_size=q.end;
                unsigned code=dns_validate(job.query,job.size) || (dns_u16(job.query+2)&0xf800) ? 1 : 2;
                dns_put16(answer+2,0x8080|code|(dns_u16(job.query+2)&0x0110)); memset(answer+6,0,6);
            }
        }
        dns_put16(answer+2,dns_u16(answer+2)|0x0080);
        release_slot(pool,&job,config,answer,response_size);
        double elapsed=(double)(dns_now_ms()-job.started);
        if (logging) {
            char peer[64]="";
            getnameinfo((struct sockaddr *)&job.peer,job.peer_size,peer,sizeof(peer),NULL,0,NI_NUMERICHOST);
            struct json_object *event=telemetry_event(job.query,job.size,answer,response_size,
                config->last_path,config->last_rule,config->last_source,config->last_group,
                config->last_upstream,peer,false,elapsed);
            decorate_event(event,config);
            if (event && config->ai_attempted && (answer[3]&15) && !config->ai_note)
                json_string(event,"ai_note","attempted");
            if (event && job.received_us) {
                json_number(event,"prequeue_us",job.prequeue_us);
                json_number(event,"client_socket_us",job.socket_us);
            }
            if (event) json_number(event,"queue_ms",job.queue_ms);
            if (event && job.deferred_ms) json_number(event,"deferred_ms",job.deferred_ms);
            if (event && waited_for_reply) json_object_object_add(event,"waited_for_reply",json_object_new_boolean(true));
            if (event && config->ordinary_wait) json_string(event,"normal_note","recovery_timeout");
            if (event && config->stale_status) json_string(event,"stale_status",config->stale_status);
            pthread_mutex_lock(&telemetry_lock);
            telemetry_record(root->telemetry,event);
            if (event) json_object_put(event);
            pthread_mutex_unlock(&telemetry_lock);
        } else {
            struct dns_question q;
            if (!dns_question(job.query,job.size,&q)) {
                pthread_mutex_lock(&telemetry_lock);
                telemetry_count_reply(root->telemetry,&q,config->last_path,job.query,answer,response_size,elapsed,
                                      config->ai_request,config->ai_note ? config->ai_note : config->ai_attempted ? "attempted" : NULL,
                                      waited_for_reply,job.deferred_ms || !strcmp(config->last_origin,"stale"));
                pthread_mutex_unlock(&telemetry_lock);
            }
        }
        if (job.tcp) {
            dns_put16(frame,(uint16_t)response_size);
            int failed=socket_io(job.fd,frame,response_size+2,true);
            struct tcp_peer peer={job.fd,job.tcp_queries+1,job.tcp_deadline};
            if (failed || stopping || peer.queries>=16 || dns_now_ms()>=peer.deadline ||
                send(pool->reuse[1],&peer,sizeof(peer),MSG_NOSIGNAL)!=sizeof(peer)) close(job.fd);
        } else answer_udp(job.fd,&job.peer,job.peer_size,job.query,job.size,answer,response_size);
        free(job.query);
    }
    free(frame); return NULL;
}
