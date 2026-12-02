_TEXT   SEGMENT ALIGN(16) 'CODE'

PUBLIC  rvm_nt_syscall

rvm_nt_syscall  PROC
    mov     r11, rdx
    mov     r10, r8 
    mov     rdx, r9
    mov     r8,  QWORD PTR [rsp+28h]
    mov     r9,  QWORD PTR [rsp+30h] 
    mov     rax, QWORD PTR [rsp+38h]
    mov     QWORD PTR [rsp+28h], rax 
    mov     rax, QWORD PTR [rsp+40h]
    mov     QWORD PTR [rsp+30h], rax
    mov     eax, ecx
    jmp     r11
rvm_nt_syscall  ENDP

_TEXT   ENDS

END
