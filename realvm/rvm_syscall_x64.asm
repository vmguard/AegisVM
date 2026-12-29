; long rvm_nt_syscall(unsigned long ssn, void *gadget, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6);
; rcx = ssn, rdx = gadget, r8 = a1, r9 = a2, [rsp+28h] = a3, [rsp+30h] = a4, [rsp+38h] = a5, [rsp+40h] = a6.
_TEXT   SEGMENT ALIGN(16) 'CODE'

PUBLIC  rvm_nt_syscall

rvm_nt_syscall  PROC
    mov     r11, rdx 
    mov     r10, r8
    mov     rdx, r9
    mov     r8, QWORD PTR [rsp+28h]
    mov     r9, QWORD PTR [rsp+30h]
    mov     rax, QWORD PTR [rsp+38h]
    mov     QWORD PTR [rsp+28h], rax        
    mov     rax, QWORD PTR [rsp+40h]
    mov     QWORD PTR [rsp+30h], rax
    mov     eax, ecx  ; eax = ssn
    jmp     r11 ; ntdll: syscall ; ret
rvm_nt_syscall  ENDP

_TEXT   ENDS

END
