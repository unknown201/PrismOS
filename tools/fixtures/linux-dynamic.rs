//! Relocation-free dynamic application: checks both initial loading and execve.
#![no_std]
core::arch::global_asm!(
    r#"
.global _start
.section .text
_start:
    // glibc makes stacks executable with PROT_GROWSDOWN when a DSO requests it.
    // Changing the top page must update the lower stack pages as well.
    mov rdi, rsp
    and rdi, -4096
    mov r14, rdi
    mov eax, 10
    mov esi, 4096
    mov edx, 0x1000007
    syscall
    test rax, rax
    jnz 9f
    lea rbx, [rsp - 8192]
    mov byte ptr [rbx], 0xb8
    mov dword ptr [rbx + 1], 42
    mov byte ptr [rbx + 5], 0xc3
    call rbx
    cmp eax, 42
    jne 9f
    mov eax, 10
    mov rdi, r14
    mov esi, 4096
    mov edx, 0x1000003
    syscall
    test rax, rax
    jnz 9f
    // A reservation larger than the guest's RAM must not commit physical pages.
    mov eax, 9
    xor edi, edi
    mov esi, 0x80000000
    xor edx, edx
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    test rax, rax
    js 9f
    mov r12, rax
    lea r13, [rax + 4096]
    mov eax, 10
    mov rdi, r13
    mov esi, 4096
    mov edx, 3
    syscall
    test rax, rax
    jnz 9f
    mov qword ptr [r13], 12345
    mov eax, 10
    mov rdi, r13
    mov esi, 4096
    mov edx, 0x1000003
    syscall
    cmp rax, -22
    jne 9f
    mov eax, 10
    mov rdi, r13
    mov esi, 4096
    xor edx, edx
    syscall
    test rax, rax
    jnz 9f
    mov eax, 1
    mov edi, 1
    mov rsi, r13
    mov edx, 8
    syscall
    cmp rax, -14
    jne 9f
    mov eax, 10
    mov rdi, r13
    mov esi, 4096
    mov edx, 3
    syscall
    test rax, rax
    jnz 9f
    cmp qword ptr [r13], 12345
    jne 9f
    mov eax, 10
    lea rdi, [r13 + 1]
    mov esi, 4096
    mov edx, 3
    syscall
    cmp rax, -22
    jne 9f
    mov eax, 11
    mov rdi, r12
    mov esi, 0x80000000
    syscall
    test rax, rax
    jnz 9f
    mov eax, 10
    mov rdi, r13
    mov esi, 4096
    mov edx, 3
    syscall
    cmp rax, -12
    jne 9f
    sub rsp, 64
    mov rax, 0x1122334455667788
    mov [rsp + 36], rax
    mov eax, 16
    xor edi, edi
    mov esi, 0x5401
    mov rdx, rsp
    syscall
    test rax, rax
    jnz 9f
    mov rax, 0x1122334455667788
    cmp [rsp + 36], rax
    jne 9f
    add rsp, 64
    mov eax, 257
    mov edi, 0xffffff9c
    lea rsi, [rip + relative]
    xor edx, edx
    syscall
    test rax, rax
    js 9f
    mov rdi, rax
    mov eax, 3
    syscall
    mov eax, 257
    mov edi, -123
    lea rsi, [rip + absolute]
    xor edx, edx
    syscall
    test rax, rax
    js 9f
    mov rdi, rax
    mov eax, 3
    syscall
    cmp qword ptr [rsp], 2
    je 2f
    mov eax, 1
    mov edi, 1
    lea rsi, [rip + initial]
    lea rdx, [rip + initial_end]
    sub rdx, rsi
    syscall
    sub rsp, 32
    lea rax, [rip + name]
    mov [rsp], rax
    lea rax, [rip + child]
    mov [rsp + 8], rax
    mov qword ptr [rsp + 16], 0
    mov eax, 59
    lea rdi, [rip + path]
    mov rsi, rsp
    xor edx, edx
    syscall
    mov edi, 43
    jmp 3f
2:
    mov eax, 1
    mov edi, 1
    lea rsi, [rip + success]
    lea rdx, [rip + success_end]
    sub rdx, rsi
    syscall
    xor edi, edi
3:
    mov eax, 60
    syscall
9:
    mov edi, 44
    jmp 3b
.section .rodata
initial: .ascii "loader-linux: dynamic entry OK\n"
initial_end:
success: .ascii "loader-linux: execve OK\n"
success_end:
name: .asciz "loader-linux"
child: .asciz "--child"
path: .asciz "/proc/self/exe"
relative: .asciz "lib/prism-test-ld.so"
absolute: .asciz "/lib/prism-test-ld.so"
"#
);
