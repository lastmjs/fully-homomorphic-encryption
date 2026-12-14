#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
static double now(){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1e3+t.tv_nsec/1e6;}
int main(){ const int n=1<<22; int32_t *x=malloc(4*n),*y=malloc(4*n),*o=malloc(4*n); for(int i=0;i<n;i++){x[i]=i%1000;y[i]=(i*7)%1000;}
 volatile int64_t sink=0; double t; int R=50;
 for(int w=0;w<5;w++){int64_t s=0;for(int i=0;i<n;i++)s+=x[i];sink+=s;}
 t=now(); for(int r=0;r<R;r++){int64_t s=0;for(int i=0;i<n;i++)s+=x[i];sink+=s;} printf("sum %.3f ms\n",(now()-t)/R);
 t=now(); for(int r=0;r<R;r++){int64_t s=0;for(int i=0;i<n;i++)s+=(int64_t)x[i]*y[i];sink+=s;} printf("dot %.3f ms\n",(now()-t)/R);
 t=now(); for(int r=0;r<R;r++){for(int i=0;i<n;i++)o[i]=x[i]+y[i];sink+=o[r];} printf("add %.3f ms\n",(now()-t)/R);
 t=now(); for(int r=0;r<R;r++){for(int i=0;i<n;i++)o[i]=x[i]*y[i];sink+=o[r];} printf("mul %.3f ms\n",(now()-t)/R);
 t=now(); for(int r=0;r<R;r++){for(int i=0;i<n;i++)o[i]=3*x[i]+7;sink+=o[r];} printf("affine %.3f ms\n",(now()-t)/R);
 return (int)(sink&1);}
