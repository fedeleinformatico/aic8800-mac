// Sblocca la chiavetta AIC8800D80 "Pandora" dalla modalità disco driver (1111:1111)
// alla modalità Wi-Fi (a69c:8d80).
// diskutil eject non basta: la chiavetta cambia modo solo con due CDB SCSI proprietari
// (0xFD ... F3, poi 0xFD ... F2), presi dalla regola usb_modeswitch del driver Linux.
// Va lanciato con sudo: macOS tiene l'interfaccia col suo driver mass storage.
#include <libusb-1.0/libusb.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
static FILE*logf;
static void log_cb(libusb_context*c,enum libusb_log_level l,const char*m){(void)c;(void)l;fputs(m,logf);fflush(logf);}
static void send_cbw(libusb_device_handle*h,unsigned char out,unsigned char in,unsigned char last){
  unsigned char cbw[31]={0x55,0x53,0x42,0x43, 0x87,0x65,0x43,0x21, 0,0,0,0, 0x00,0x00,0x10, 0xfd};
  cbw[30]=last;
  int n=0,r=libusb_bulk_transfer(h,out,cbw,31,&n,3000);
  printf("CDB ..%02X inviato: %s (%d byte)\n",last,libusb_error_name(r),n);
  unsigned char csw[13]; r=libusb_bulk_transfer(h,in,csw,13,&n,3000);
  printf("  risposta: %s (%d byte)\n",libusb_error_name(r),n);
}
int main(void){
  libusb_context*ctx; libusb_init(&ctx);
  // Diagnostica libusb completa in run/switch-debug.log: da AppleScript vedo solo l'ultima riga.
  logf=fopen("run/switch-debug.log","w");
  if(logf){ libusb_set_log_cb(NULL,log_cb,LIBUSB_LOG_CB_GLOBAL);
            libusb_set_option(ctx,LIBUSB_OPTION_LOG_LEVEL,LIBUSB_LOG_LEVEL_DEBUG); }
  // Da root il detach "cattura" la chiavetta facendola ri-enumerare. Su una chiavetta appena
  // collegata (driver disco di macOS attaccato) il claim dopo la cattura può fallire per tutto
  // il giro con "out of resources"; su una già catturata una volta invece riesce. Quindi fino
  // a 3 giri completi: apro, detach, claim ripetuti; se falliscono chiudo (rilascia la cattura)
  // e ricomincio. Dentro un giro non chiudo l'handle: annullerebbe la cattura.
  libusb_device_handle*h=NULL; int r=-1, rd=0, aperta=0;
  for(int giro=0; giro<3 && r; giro++){
    if(giro){ printf("giro %d: riapro la chiavetta\n",giro+1); sleep(2); }
    h=NULL;
    for(int i=0;i<10 && !h;i++){ if(i) usleep(500000); h=libusb_open_device_with_vid_pid(ctx,0x1111,0x1111); }
    if(!h) continue;
    aperta=1;
    rd=libusb_detach_kernel_driver(h,0);
    printf("detach driver macOS: %s\n",libusb_error_name(rd));
    for(int i=0;i<10;i++){ usleep(300000); r=libusb_claim_interface(h,0); if(!r) break; }
    if(r){ printf("claim: %s\n",libusb_error_name(r)); libusb_close(h); h=NULL; }
  }
  if(!aperta){fprintf(stderr,"chiavetta 1111:1111 non trovata (già sbloccata?)\n");return 1;}
  if(r){fprintf(stderr,"claim fallito: %s dopo il detach (%s): dettagli in run/switch-debug.log\n",
                libusb_error_name(r),libusb_error_name(rd));return 1;}
  libusb_device*d=libusb_get_device(h); struct libusb_config_descriptor*c; libusb_get_active_config_descriptor(d,&c);
  unsigned char ep_out=0,ep_in=0; const struct libusb_interface_descriptor*a=&c->interface[0].altsetting[0];
  for(int i=0;i<a->bNumEndpoints;i++){unsigned char e=a->endpoint[i].bEndpointAddress;
    if((a->endpoint[i].bmAttributes&3)==2){ if(e&0x80) ep_in=e; else ep_out=e; }}
  printf("endpoint out=0x%02x in=0x%02x\n",ep_out,ep_in);
  send_cbw(h,ep_out,ep_in,0xf3);
  send_cbw(h,ep_out,ep_in,0xf2);
  libusb_release_interface(h,0); libusb_close(h); libusb_exit(ctx);
  puts("fatto: tra qualche secondo dovrebbe ricomparire come a69c:8d80");
  return 0;
}
