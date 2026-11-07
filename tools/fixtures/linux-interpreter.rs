//! A relocatable ELF interpreter for local QEMU tests, built with rustc + rust-lld.
//! It validates auxv and jumps to AT_ENTRY. It deliberately is not a libc loader.
#![no_std]
core::arch::global_asm!(
    r#"
.global _start
.section .text
_start:
    mov rax, [rsp]
    lea rbx, [rsp + rax*8 + 16]
2:
    cmp qword ptr [rbx], 0
    lea rbx, [rbx + 8]
    jne 2b
    xor r14d, r14d
    xor r15d, r15d
3:
    mov rax, [rbx]
    mov rdx, [rbx + 8]
    add rbx, 16
    test rax, rax
    jz 7f
    cmp rax, 3
    jne 4f
    test rdx, rdx
    jz 9f
    or r14d, 1
4:
    cmp rax, 7
    jne 5f
    lea rcx, [rip + __ehdr_start]
    cmp rdx, rcx
    jne 9f
    or r14d, 2
5:
    cmp rax, 9
    jne 6f
    mov r15, rdx
6:
    cmp rax, 31
    jne 3b
    mov ecx, 4096
8:
    cmp byte ptr [rdx], 0
    je 10f
    inc rdx
    loop 8b
    jmp 9f
10:
    or r14d, 4
    jmp 3b
7:
    cmp r14d, 7
    jne 9f
    test r15, r15
    jz 9f
    xor edx, edx
    jmp r15
9:
    mov eax, 1
    mov edi, 2
    lea rsi, [rip + error]
    lea rdx, [rip + error_end]
    sub rdx, rsi
    syscall
    mov eax, 60
    mov edi, 42
    syscall
.section .rodata
error: .ascii "loader-linux: invalid auxiliary vector\n"
error_end:
"#
);
