/* Silence BinaryCore: offline, read-only PE structural analysis. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#define MAX_FILE (128u*1024u*1024u)
#define MAX_SECTIONS 96u
struct section { char name[9]; uint32_t size, flags; double entropy; int valid; };
struct result { unsigned machine, bits, count, dll; uint32_t timestamp; int cert; struct section sections[MAX_SECTIONS]; };
static int span(size_t n,size_t p,size_t len){return p<=n && len<=n-p;}
static uint16_t u16(const unsigned char *b,size_t p){return (uint16_t)(b[p]|((uint16_t)b[p+1]<<8));}
static uint32_t u32(const unsigned char *b,size_t p){return (uint32_t)b[p]|((uint32_t)b[p+1]<<8)|((uint32_t)b[p+2]<<16)|((uint32_t)b[p+3]<<24);}
static double entropy(const unsigned char *b,size_t n){size_t c[256]={0};double e=0; if(!n)return 0;for(size_t i=0;i<n;i++)c[b[i]]++;for(unsigned i=0;i<256;i++)if(c[i]){double p=(double)c[i]/(double)n;e-=p*log2(p);}return e;}
static int parse(const unsigned char *b,size_t n,struct result *r){
 memset(r,0,sizeof *r);if(!span(n,0,64)||b[0]!='M'||b[1]!='Z')return 0;
 size_t p=u32(b,60);if(!span(n,p,24)||memcmp(b+p,"PE\0\0",4))return 0;
 r->machine=u16(b,p+4);r->count=u16(b,p+6);r->timestamp=u32(b,p+8);unsigned os=u16(b,p+20);size_t o=p+24;
 if(!r->count||r->count>MAX_SECTIONS||!span(n,o,os)||os<72)return 0;
 unsigned magic=u16(b,o);if(magic==0x10b)r->bits=32;else if(magic==0x20b)r->bits=64;else return 0;
 size_t base=r->bits==32?96:112; if(os<base)return 0;r->dll=u16(b,o+70);
 if(u32(b,o+base-4)>4&&os>=base+40){uint32_t pos=u32(b,o+base+32),sz=u32(b,o+base+36);r->cert=(pos&&sz)?(span(n,pos,sz)?1:-1):0;}
 size_t s=o+os;if(!span(n,s,(size_t)r->count*40))return 0;
 for(unsigned i=0;i<r->count;i++){size_t q=s+i*40;struct section *a=&r->sections[i];for(unsigned k=0;k<8;k++){unsigned char x=b[q+k];if(!x)break;a->name[k]=(x>=32&&x<=126)?(char)x:'?';}a->size=u32(b,q+16);uint32_t off=u32(b,q+20);a->flags=u32(b,q+36);a->valid=!a->size||span(n,off,a->size);if(a->valid&&a->size)a->entropy=entropy(b+off,a->size>1048576u?1048576u:a->size);}
 return 1;
}
static void esc(FILE *f,const char *s){for(;*s;s++){switch(*s){case '&':fputs("&amp;",f);break;case '<':fputs("&lt;",f);break;case '>':fputs("&gt;",f);break;case '"':fputs("&quot;",f);break;default:fputc((unsigned char)*s,f);}}}
static int report(const char *out,const struct result *r,size_t n){FILE *f=fopen(out,"wbx");if(!f)return 0;
 fputs("<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>Silence BinaryCore</title><style>body{background:#09090b;color:#fafafa;font:16px system-ui;margin:5vw;max-width:1100px}h1{font-size:2.4rem}section{border:1px solid #333;padding:24px;border-radius:16px;margin:16px 0;animation:appear .35s ease}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:10px;border-bottom:1px solid #333}small{color:#aaa}@keyframes appear{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}@media(prefers-reduced-motion:reduce){section{animation:none}}</style><h1>&#128737; Silence / BinaryCore</h1><small>OFFLINE PE STRUCTURE REPORT</small><section>",f);
 fprintf(f,"<h2>Overview</h2><p>File bytes: %zu | PE%u | Machine: 0x%04X | Sections: %u</p><p>ASLR flag: %s | NX flag: %s | CFG flag: %s</p><p>Certificate table: %s (signature not verified)</p></section><section><h2>Sections</h2><table><tr><th>Name</th><th>Raw bytes</th><th>Entropy (0-8; first 1 MiB max)</th><th>Range</th><th>W+X flags</th></tr>",n,r->bits,r->machine,r->count,(r->dll&0x40)?"set":"not set",(r->dll&0x100)?"set":"not set",(r->dll&0x4000)?"set":"not set",r->cert==1?"present":r->cert==-1?"invalid range":"absent");
 for(unsigned i=0;i<r->count;i++){const struct section *s=&r->sections[i];fputs("<tr><td>",f);esc(f,s->name);fprintf(f,"</td><td>%u</td><td>",s->size);if(s->valid)fprintf(f,"%.3f",s->entropy);else fputs("N/A",f);fprintf(f,"</td><td>%s</td><td>%s</td></tr>",s->valid?"valid":"invalid",(s->flags&0xA0000000u)==0xA0000000u?"both set":"no");}
 fputs("</table></section><section>Flags and entropy are observations, not a malware verdict. No execution or signature verification. Silence / MIT.</section></html>",f);int failed=ferror(f);return fclose(f)==0&&!failed;}
static void w32(unsigned char *b,size_t p,uint32_t v){for(unsigned i=0;i<4;i++)b[p+i]=(unsigned char)(v>>(8*i));}
static int selftest(void){unsigned char b[512]={0};struct result r;b[0]='M';b[1]='Z';w32(b,60,64);memcpy(b+64,"PE\0\0",4);b[70]=1;b[84]=112;b[88]=11;b[89]=2;memcpy(b+200,"<test>",6);w32(b,216,4);w32(b,220,300);b[300]=1;b[301]=2;b[302]=3;b[303]=4;
 if(!parse(b,sizeof b,&r)||r.bits!=64||r.count!=1||fabs(r.sections[0].entropy-2)>0.001)return 1;
 if(parse(b,100,&r))return 2;
 w32(b,220,510);if(!parse(b,sizeof b,&r)||r.sections[0].valid)return 3;puts("PASS: PE header, entropy, truncated header, invalid section range");return 0;}
int main(int argc,char **argv){if(argc==2&&!strcmp(argv[1],"--self-test"))return selftest();char path[4096];const char *out=argc>2?argv[2]:"binarycore-report.html";const char *target=argc>1?argv[1]:path;if(argc<2){fputs("Target PE File : ",stdout);fflush(stdout);if(!fgets(path,sizeof path,stdin))return 1;path[strcspn(path,"\r\n")]=0;}FILE *f=fopen(target,"rb");if(!f){perror("Input");return 1;}if(fseek(f,0,SEEK_END)){fclose(f);return 1;}long len=ftell(f);if(len<=0||(unsigned long)len>MAX_FILE||fseek(f,0,SEEK_SET)){fclose(f);fputs("Invalid file size (limit 128 MiB).\n",stderr);return 1;}unsigned char *b=malloc((size_t)len);if(!b){fclose(f);return 1;}size_t got=fread(b,1,(size_t)len,f);fclose(f);struct result r;int ok=got==(size_t)len&&parse(b,got,&r);free(b);if(!ok){fputs("Not a supported or complete PE file.\n",stderr);return 2;}if(!report(out,&r,got)){perror("Report (choose a new filename)");return 3;}printf("Report saved: %s\n",out);return 0;}
