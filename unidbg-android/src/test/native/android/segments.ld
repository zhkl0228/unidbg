/* The data follows the code in the same page, and ends in the next one */
PHDRS {
  text PT_LOAD FILEHDR PHDRS FLAGS(7);
  data PT_LOAD FLAGS(7);
  dynamic PT_DYNAMIC FLAGS(6);
}

SECTIONS {
  . = SIZEOF_HEADERS;
  .hash : { *(.hash) } :text
  .gnu.hash : { *(.gnu.hash) } :text
  .dynsym : { *(.dynsym) } :text
  .dynstr : { *(.dynstr) } :text
  .text : { *(.text*) } :text
  .rodata : { *(.rodata*) } :text
  .dynamic : { *(.dynamic) } :data :dynamic
  .data : { *(.data*) } :data
  .bss : { *(.bss*) } :data
  /DISCARD/ : { *(.note*) *(.eh_frame*) *(.ARM.exidx*) *(.ARM.extab*) }
}
