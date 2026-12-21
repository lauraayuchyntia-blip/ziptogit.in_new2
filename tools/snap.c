// Watch a wine game process; freeze it (SIGSTOP) the moment the code at the CRT entry is decrypted,
// then copy the image 0x400000..0x5a6000 and check the CRT has not run yet (GS cookie still 0).
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <dirent.h>
#include <sys/uio.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
static int rd(pid_t p,unsigned a,void*b,size_t n){struct iovec l={b,n},r={(void*)(unsigned long)a,n};return process_vm_readv(p,&l,1,&r,1,0)==(ssize_t)n;}
static pid_t find(void){DIR*d=opendir("/proc");struct dirent*e;pid_t best=0;
 while((e=readdir(d))){int p=atoi(e->d_name);if(p<=1)continue;char f[64];snprintf(f,64,"/proc/%d/maps",p);FILE*m=fopen(f,"r");if(!m)continue;char l[512];
  while(fgets(l,512,m)){if(strstr(l,"hamsterball.exe")&&!strncmp(l,"00400000",8)){best=p;break;}}fclose(m);if(best)break;}
 closedir(d);return best;}
int main(int argc,char**argv){const char*out=argc>1?argv[1]:"init.bin";double tmax=argc>2?atof(argv[2]):120;
 struct timespec t0;clock_gettime(CLOCK_MONOTONIC,&t0);pid_t p=0;
 while(!p){p=find();usleep(1000);struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);if(t.tv_sec-t0.tv_sec>tmax){fprintf(stderr,"no process\n");return 2;}}
 fprintf(stderr,"found pid %d\n",p);
 unsigned char mark[11]={'s','h','a','d','o','w','.','p','n','g',0},b[11];long polls=0;
 for(;;){polls++;if(rd(p,0x50ba28,b,11)&&!memcmp(b,mark,11))break;
  if(kill(p,0)){fprintf(stderr,"process gone\n");return 3;}}
 kill(p,SIGSTOP);fprintf(stderr,"stopped after %ld polls\n",polls);
 size_t n=0x5a6000-0x400000;unsigned char*img=malloc(n);
 if(!rd(p,0x400000,img,n)){fprintf(stderr,"read image failed\n");kill(p,SIGKILL);return 4;}
 unsigned cookie=*(unsigned*)(img+0x106770),crt=*(unsigned*)(img+0x110780);
 fprintf(stderr,"cookie=%08x  [510780]=%08x  shadow=%.10s\n",cookie,crt,img+0x10ba28);
 FILE*f=fopen(out,"wb");fwrite(img,1,n,f);fclose(f);
 kill(p,SIGKILL);
 return (cookie==0&&crt==0&&!memcmp(img+0x10ba28,mark,11))?0:1;}
