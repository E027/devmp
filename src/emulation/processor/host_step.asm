; runs one instruction with the registers of a host_registers_t and puts back what it leaves in them: the general-purpose
; ones, the vectors and the flags

G_FIRST     equ 200h    ; host_registers_t::m_gprs
FLAGS       equ 280h    ; ::m_flags
CONTROL     equ 288h    ; ::m_mxcsr

SAVED       equ 20h     ; the caller's xmm6 to xmm15, in this frame
ROOM        equ 0C8h

.code

; void devmp_host_step( host_registers_t* registers, const void* code )
devmp_host_step PROC FRAME
    push    rbx
    .pushreg rbx
    push    rbp
    .pushreg rbp
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    push    r14
    .pushreg r14
    push    r15
    .pushreg r15
    sub     rsp, ROOM
    .allocstack ROOM

N = 6
REPEAT 10
    movaps  xmmword ptr [rsp + SAVED + (N - 6) * 10h], @CatStr( xmm, %N )
    .savexmm128 @CatStr( xmm, %N ), SAVED + (N - 6) * 10h
N = N + 1
ENDM
    .endprolog

    mov     [rsp], rcx
    mov     [rsp + 8], rdx
    stmxcsr dword ptr [rsp + 10h]
    ldmxcsr dword ptr [rcx + CONTROL]

N = 0
REPEAT 16
    vmovups @CatStr( ymm, %N ), ymmword ptr [rcx + N * 20h]
N = N + 1
ENDM

    push    qword ptr [rcx + FLAGS]
    popfq

    mov     rax, [rcx + G_FIRST + 00h]
    mov     rdx, [rcx + G_FIRST + 10h]
    mov     rbx, [rcx + G_FIRST + 18h]
    mov     rbp, [rcx + G_FIRST + 28h]
    mov     rsi, [rcx + G_FIRST + 30h]
    mov     rdi, [rcx + G_FIRST + 38h]
    mov     r8, [rcx + G_FIRST + 40h]
    mov     r9, [rcx + G_FIRST + 48h]
    mov     r10, [rcx + G_FIRST + 50h]
    mov     r11, [rcx + G_FIRST + 58h]
    mov     r12, [rcx + G_FIRST + 60h]
    mov     r13, [rcx + G_FIRST + 68h]
    mov     r14, [rcx + G_FIRST + 70h]
    mov     r15, [rcx + G_FIRST + 78h]
    mov     rcx, [rcx + G_FIRST + 08h]

    call    qword ptr [rsp + 8]

    ; mov leaves the flags alone
    mov     [rsp + 18h], rax
    mov     rax, [rsp]
    mov     [rax + G_FIRST + 08h], rcx
    mov     [rax + G_FIRST + 10h], rdx
    mov     [rax + G_FIRST + 18h], rbx
    mov     [rax + G_FIRST + 28h], rbp
    mov     [rax + G_FIRST + 30h], rsi
    mov     [rax + G_FIRST + 38h], rdi
    mov     [rax + G_FIRST + 40h], r8
    mov     [rax + G_FIRST + 48h], r9
    mov     [rax + G_FIRST + 50h], r10
    mov     [rax + G_FIRST + 58h], r11
    mov     [rax + G_FIRST + 60h], r12
    mov     [rax + G_FIRST + 68h], r13
    mov     [rax + G_FIRST + 70h], r14
    mov     [rax + G_FIRST + 78h], r15
    mov     rcx, [rsp + 18h]
    mov     [rax + G_FIRST + 00h], rcx

    pushfq
    pop     qword ptr [rax + FLAGS]

N = 0
REPEAT 16
    vmovups ymmword ptr [rax + N * 20h], @CatStr( ymm, %N )
N = N + 1
ENDM

    ldmxcsr dword ptr [rsp + 10h]
    vzeroupper

N = 6
REPEAT 10
    movaps  @CatStr( xmm, %N ), xmmword ptr [rsp + SAVED + (N - 6) * 10h]
N = N + 1
ENDM

    add     rsp, ROOM
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbp
    pop     rbx
    ret
devmp_host_step ENDP

END
