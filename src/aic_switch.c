// Sblocca la chiavetta AIC8800D80 "Pandora" dalla modalità disco driver (1111:1111)
// alla modalità Wi-Fi (a69c:8d80).
// diskutil eject non basta: la chiavetta cambia modo solo con due CDB SCSI proprietari
// (0xFD ... F3, poi 0xFD ... F2), presi dalla regola usb_modeswitch del driver Linux.
// Va lanciato con sudo: macOS tiene l'interfaccia col suo driver mass storage.
#include <libusb-1.0/libusb.h>
#include <stdio.h>
#include <string.h>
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
  libusb_device_handle*h=libusb_open_device_with_vid_pid(ctx,0x1111,0x1111);
  if(!h){fprintf(stderr,"chiavetta 1111:1111 non trovata (già sbloccata?)\n");return 1;}
  int r=libusb_detach_kernel_driver(h,0);
  printf("detach driver macOS: %s\n",libusb_error_name(r));
  r=libusb_claim_interface(h,0);
  if(r){fprintf(stderr,"claim fallito: %s (serve sudo)\n",libusb_error_name(r));return 1;}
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
