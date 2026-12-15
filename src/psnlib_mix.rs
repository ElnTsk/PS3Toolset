// @generated - do not edit by hand.
//
// Machine translation of rap2rifkey.exe `main` (0x401170..0x4018bb), the
// klicensee derivation used by PSN Liberator's "Convert *.rap to *.klic".
// Every instruction of the original is one arm of the `pc` state machine, so
// the byte stream matches the oracle exactly.

#![allow(clippy::all)]

use crate::ps3lib::aes_ecb_decrypt_block;

const RAP_INITIAL_KEY: [u8; 16] = [
    0x86, 0x9F, 0x77, 0x45, 0xC1, 0x3F, 0xD8, 0x90,
    0xCC, 0xF2, 0x91, 0x88, 0xE3, 0xCC, 0x3E, 0xDF,
];

#[inline]
fn ld8(m: &[u8], a: u32) -> u32 {
    m[a as usize] as u32
}

#[inline]
fn ld32(m: &[u8], a: u32) -> u32 {
    u32::from_le_bytes([
        m[a as usize],
        m[a as usize + 1],
        m[a as usize + 2],
        m[a as usize + 3],
    ])
}

#[inline]
fn st8(m: &mut [u8], a: u32, v: u32) {
    m[a as usize] = v as u8;
}

#[inline]
fn st32(m: &mut [u8], a: u32, v: u32) {
    m[a as usize..a as usize + 4].copy_from_slice(&v.to_le_bytes());
}

/// `rap2rifkey <rap> <klic>` - returns the 16-byte klicensee for a 16-byte RAP.
pub fn rap_to_klic_bytes(rap: [u8; 16]) -> [u8; 16] {
    let mut m = [0u8; 0x800];
    let mut r = [0u32; 8];
    let mut zf = false;
    let mut cf = false;
    let mut sf = false;
    let of = false;
    let mut res = [0u8; 16];
    let mut v: u32;
    let mut a: u32;
    let mut b: u32;
    let mut sp: u32 = 0;

    // Entry stack: [esp] = return, [esp+4] = argc, [esp+8] = argv.
    r[4] = 0x400;
    r[5] = 0x400;
    st32(&mut m, 0x404, 3);            // argc
    st32(&mut m, 0x408, 0x500);        // argv
    st32(&mut m, 0x504, 0x600);        // argv[1]
    m[0x600] = 0x72;

    let mut pc: u32 = 0x401170;
    loop {
        match pc {
            0x401170 => {
                // push   %ebp
                r[4] = r[4].wrapping_sub(4);
                st32(&mut m, r[4], r[5]);
                pc = 0x401171;
            }
            0x401171 => {
                // mov    %esp,%ebp
                r[5] = r[4] & 0xFFFFFFFF;
                pc = 0x401173;
            }
            0x401173 => {
                // and    $0xfffffff0,%esp
                v = ((4294967280)) & (r[4]);
                r[4] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x401176;
            }
            0x401176 => {
                // push   %edi
                r[4] = r[4].wrapping_sub(4);
                st32(&mut m, r[4], r[7]);
                pc = 0x401177;
            }
            0x401177 => {
                // push   %esi
                r[4] = r[4].wrapping_sub(4);
                st32(&mut m, r[4], r[6]);
                pc = 0x401178;
            }
            0x401178 => {
                // push   %ebx
                r[4] = r[4].wrapping_sub(4);
                st32(&mut m, r[4], r[3]);
                pc = 0x401179;
            }
            0x401179 => {
                // sub    $0x64,%esp
                a = (100); b = r[4];
                cf = b < a;
                v = b.wrapping_sub(a) & 0xffffffff;
                r[4] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                pc = 0x40117c;
            }
            0x40117c => {
                // call   405620 <___main>
                r[4] = r[4].wrapping_sub(4);
                st32(&mut m, r[4], 0x401181);
                sp = r[4];
                r[0] = 0;
                r[4] = r[4].wrapping_add(4);
                pc = 0x401181;
            }
            0x401181 => {
                // cmpl   $0x2,0x8(%ebp)
                a = (2); b = ld32(&m, r[5] + (8));
                cf = b < a;
                v = b.wrapping_sub(a) & 0xffffffff;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                pc = 0x401185;
            }
            0x401185 => {
                // jle    4018a4 <_main+0x734>
                pc = if zf || (sf != of) { 0x4018a4 } else { 0x40118b };
            }
            0x40118b => {
                // mov    0xc(%ebp),%edx
                r[2] = ld32(&m, r[5] + (12)) & 0xFFFFFFFF;
                pc = 0x40118e;
            }
            0x40118e => {
                // movl   $0x4060d1,0x4(%esp)
                st32(&mut m, r[4] + (4), (4219089));
                pc = 0x401196;
            }
            0x401196 => {
                // mov    0x4(%edx),%eax
                r[0] = ld32(&m, r[2] + (4)) & 0xFFFFFFFF;
                pc = 0x401199;
            }
            0x401199 => {
                // mov    %eax,(%esp)
                st32(&mut m, r[4], r[0]);
                pc = 0x40119c;
            }
            0x40119c => {
                // call   405630 <_fopen>
                r[4] = r[4].wrapping_sub(4);
                st32(&mut m, r[4], 0x4011a1);
                sp = r[4];
                r[0] = 0x500000;
                r[4] = r[4].wrapping_add(4);
                pc = 0x4011a1;
            }
            0x4011a1 => {
                // test   %eax,%eax
                v = (r[0]) & (r[0]);
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4011a3;
            }
            0x4011a3 => {
                // mov    %eax,%ebx
                r[3] = r[0] & 0xFFFFFFFF;
                pc = 0x4011a5;
            }
            0x4011a5 => {
                // je     4018c0 <_main+0x750>
                pc = if zf { 0x4018c0 } else { 0x4011ab };
            }
            0x4011ab => {
                // lea    0x50(%esp),%edi
                r[7] = (r[4] + (80)) & 0xFFFFFFFF & 0xFFFFFFFF;
                pc = 0x4011af;
            }
            0x4011af => {
                // mov    %eax,0xc(%esp)
                st32(&mut m, r[4] + (12), r[0]);
                pc = 0x4011b3;
            }
            0x4011b3 => {
                // movl   $0x1,0x8(%esp)
                st32(&mut m, r[4] + (8), (1));
                pc = 0x4011bb;
            }
            0x4011bb => {
                // movl   $0x10,0x4(%esp)
                st32(&mut m, r[4] + (4), (16));
                pc = 0x4011c3;
            }
            0x4011c3 => {
                // mov    %edi,(%esp)
                st32(&mut m, r[4], r[7]);
                pc = 0x4011c6;
            }
            0x4011c6 => {
                // call   405638 <_fread>
                r[4] = r[4].wrapping_sub(4);
                st32(&mut m, r[4], 0x4011cb);
                sp = r[4];
                let p = ld32(&m, sp + 4) as usize;
                m[p..p + 16].copy_from_slice(&rap);
                r[0] = 1;
                r[4] = r[4].wrapping_add(4);
                pc = 0x4011cb;
            }
            0x4011cb => {
                // xor    %ecx,%ecx
                v = (r[1]) ^ (r[1]);
                r[1] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4011cd;
            }
            0x4011cd => {
                // mov    %ebx,(%esp)
                st32(&mut m, r[4], r[3]);
                pc = 0x4011d0;
            }
            0x4011d0 => {
                // cmp    $0x1,%eax
                a = (1); b = r[0];
                cf = b < a;
                v = b.wrapping_sub(a) & 0xffffffff;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                pc = 0x4011d3;
            }
            0x4011d3 => {
                // sete   %cl
                v = if zf { 1 } else { 0 };
                r[1] = (r[1] & !0xFF) | (v & 0xFF);
                pc = 0x4011d6;
            }
            0x4011d6 => {
                // mov    %ecx,%esi
                r[6] = r[1] & 0xFFFFFFFF;
                pc = 0x4011d8;
            }
            0x4011d8 => {
                // sub    $0x1,%esi
                a = (1); b = r[6];
                cf = b < a;
                v = b.wrapping_sub(a) & 0xffffffff;
                r[6] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                pc = 0x4011db;
            }
            0x4011db => {
                // call   405640 <_fclose>
                r[4] = r[4].wrapping_sub(4);
                st32(&mut m, r[4], 0x4011e0);
                sp = r[4];
                r[0] = 0;
                r[4] = r[4].wrapping_add(4);
                pc = 0x4011e0;
            }
            0x4011e0 => {
                // cmp    $0xffffffff,%esi
                a = (4294967295); b = r[6];
                cf = b < a;
                v = b.wrapping_sub(a) & 0xffffffff;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                pc = 0x4011e3;
            }
            0x4011e3 => {
                // je     4018c0 <_main+0x750>
                pc = if zf { 0x4018c0 } else { 0x4011e9 };
            }
            0x4011e9 => {
                // lea    0x30(%esp),%eax
                r[0] = (r[4] + (48)) & 0xFFFFFFFF & 0xFFFFFFFF;
                pc = 0x4011ed;
            }
            0x4011ed => {
                // mov    %eax,0x8(%esp)
                st32(&mut m, r[4] + (8), r[0]);
                pc = 0x4011f1;
            }
            0x4011f1 => {
                // movl   $0x0,0x40(%esp)
                st32(&mut m, r[4] + (64), (0));
                pc = 0x4011f9;
            }
            0x4011f9 => {
                // movl   $0x0,0x44(%esp)
                st32(&mut m, r[4] + (68), (0));
                pc = 0x401201;
            }
            0x401201 => {
                // movl   $0x0,0x48(%esp)
                st32(&mut m, r[4] + (72), (0));
                pc = 0x401209;
            }
            0x401209 => {
                // movl   $0x0,0x4c(%esp)
                st32(&mut m, r[4] + (76), (0));
                pc = 0x401211;
            }
            0x401211 => {
                // mov    %edi,0x4(%esp)
                st32(&mut m, r[4] + (4), r[7]);
                pc = 0x401215;
            }
            0x401215 => {
                // movl   $0x406000,(%esp)
                st32(&mut m, r[4], (4218880));
                pc = 0x40121c;
            }
            0x40121c => {
                // call   402320 <_aes128>
                r[4] = r[4].wrapping_sub(4);
                st32(&mut m, r[4], 0x401221);
                sp = r[4];
                let ip = ld32(&m, sp + 8) as usize;
                let op = ld32(&m, sp + 12) as usize;
                let kb = RAP_INITIAL_KEY;
                let mut ib = [0u8; 16];
                ib.copy_from_slice(&m[ip..ip + 16]);
                let ob = aes_ecb_decrypt_block(&kb, &ib);
                m[op..op + 16].copy_from_slice(&ob);
                r[0] = 0;
                r[4] = r[4].wrapping_add(4);
                pc = 0x401221;
            }
            0x401221 => {
                // movzbl 0x3c(%esp),%ebx
                r[3] = ld8(&m, r[4] + (60)) & 0xFFFFFFFF;
                pc = 0x401226;
            }
            0x401226 => {
                // movzbl 0x34(%esp),%ecx
                r[1] = ld8(&m, r[4] + (52)) & 0xFFFFFFFF;
                pc = 0x40122b;
            }
            0x40122b => {
                // movzbl 0x39(%esp),%eax
                r[0] = ld8(&m, r[4] + (57)) & 0xFFFFFFFF;
                pc = 0x401230;
            }
            0x401230 => {
                // movzbl 0x33(%esp),%edx
                r[2] = ld8(&m, r[4] + (51)) & 0xFFFFFFFF;
                pc = 0x401235;
            }
            0x401235 => {
                // mov    %bl,0x29(%esp)
                st8(&mut m, r[4] + (41), (r[3] & 0xFF));
                pc = 0x401239;
            }
            0x401239 => {
                // movzbl 0x31(%esp),%ebx
                r[3] = ld8(&m, r[4] + (49)) & 0xFFFFFFFF;
                pc = 0x40123e;
            }
            0x40123e => {
                // mov    %cl,0x2b(%esp)
                st8(&mut m, r[4] + (43), (r[1] & 0xFF));
                pc = 0x401242;
            }
            0x401242 => {
                // movzbl 0x32(%esp),%ecx
                r[1] = ld8(&m, r[4] + (50)) & 0xFFFFFFFF;
                pc = 0x401247;
            }
            0x401247 => {
                // mov    %al,0x2d(%esp)
                st8(&mut m, r[4] + (45), (r[0] & 0xFF));
                pc = 0x40124b;
            }
            0x40124b => {
                // movzbl 0x3b(%esp),%eax
                r[0] = ld8(&m, r[4] + (59)) & 0xFFFFFFFF;
                pc = 0x401250;
            }
            0x401250 => {
                // mov    %dl,0x2c(%esp)
                st8(&mut m, r[4] + (44), (r[2] & 0xFF));
                pc = 0x401254;
            }
            0x401254 => {
                // movzbl 0x36(%esp),%esi
                r[6] = ld8(&m, r[4] + (54)) & 0xFFFFFFFF;
                pc = 0x401259;
            }
            0x401259 => {
                // mov    %bl,0x2a(%esp)
                st8(&mut m, r[4] + (42), (r[3] & 0xFF));
                pc = 0x40125d;
            }
            0x40125d => {
                // movzbl 0x37(%esp),%ebx
                r[3] = ld8(&m, r[4] + (55)) & 0xFFFFFFFF;
                pc = 0x401262;
            }
            0x401262 => {
                // mov    %cl,0x2f(%esp)
                st8(&mut m, r[4] + (47), (r[1] & 0xFF));
                pc = 0x401266;
            }
            0x401266 => {
                // movzbl 0x30(%esp),%ecx
                r[1] = ld8(&m, r[4] + (48)) & 0xFFFFFFFF;
                pc = 0x40126b;
            }
            0x40126b => {
                // mov    %al,0x2e(%esp)
                st8(&mut m, r[4] + (46), (r[0] & 0xFF));
                pc = 0x40126f;
            }
            0x40126f => {
                // movzbl 0x3f(%esp),%edx
                r[2] = ld8(&m, r[4] + (63)) & 0xFFFFFFFF;
                pc = 0x401274;
            }
            0x401274 => {
                // movzbl 0x38(%esp),%eax
                r[0] = ld8(&m, r[4] + (56)) & 0xFFFFFFFF;
                pc = 0x401279;
            }
            0x401279 => {
                // mov    %bl,0x26(%esp)
                st8(&mut m, r[4] + (38), (r[3] & 0xFF));
                pc = 0x40127d;
            }
            0x40127d => {
                // movzbl 0x35(%esp),%ebx
                r[3] = ld8(&m, r[4] + (53)) & 0xFFFFFFFF;
                pc = 0x401282;
            }
            0x401282 => {
                // mov    %cl,0x25(%esp)
                st8(&mut m, r[4] + (37), (r[1] & 0xFF));
                pc = 0x401286;
            }
            0x401286 => {
                // movzbl 0x3a(%esp),%ecx
                r[1] = ld8(&m, r[4] + (58)) & 0xFFFFFFFF;
                pc = 0x40128b;
            }
            0x40128b => {
                // movl   $0x5,0x1c(%esp)
                st32(&mut m, r[4] + (28), (5));
                pc = 0x401293;
            }
            0x401293 => {
                // mov    %bl,0x21(%esp)
                st8(&mut m, r[4] + (33), (r[3] & 0xFF));
                pc = 0x401297;
            }
            0x401297 => {
                // movzbl 0x3e(%esp),%ebx
                r[3] = ld8(&m, r[4] + (62)) & 0xFFFFFFFF;
                pc = 0x40129c;
            }
            0x40129c => {
                // mov    %cl,0x24(%esp)
                st8(&mut m, r[4] + (36), (r[1] & 0xFF));
                pc = 0x4012a0;
            }
            0x4012a0 => {
                // movzbl 0x3d(%esp),%ecx
                r[1] = ld8(&m, r[4] + (61)) & 0xFFFFFFFF;
                pc = 0x4012a5;
            }
            0x4012a5 => {
                // mov    %bl,0x23(%esp)
                st8(&mut m, r[4] + (35), (r[3] & 0xFF));
                pc = 0x4012a9;
            }
            0x4012a9 => {
                // mov    %cl,0x22(%esp)
                st8(&mut m, r[4] + (34), (r[1] & 0xFF));
                pc = 0x4012ad;
            }
            0x4012ad => {
                // jmp    40153f <_main+0x3cf>
                pc = 0x40153f;
            }
            0x4012b2 => {
                // test   %edi,%edi
                v = (r[7]) & (r[7]);
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4012b4;
            }
            0x4012b4 => {
                // je     401692 <_main+0x522>
                pc = if zf { 0x401692 } else { 0x4012ba };
            }
            0x4012ba => {
                // movb   $0x5c,0x2c(%esp)
                st8(&mut m, r[4] + (44), (92));
                pc = 0x4012bf;
            }
            0x4012bf => {
                // xor    %edi,%edi
                v = (r[7]) ^ (r[7]);
                r[7] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4012c1;
            }
            0x4012c1 => {
                // mov    $0x1,%edx
                r[2] = (1) & 0xFFFFFFFF;
                pc = 0x4012c6;
            }
            0x4012c6 => {
                // mov    %esi,%eax
                r[0] = r[6] & 0xFFFFFFFF;
                pc = 0x4012c8;
            }
            0x4012c8 => {
                // sub    %dl,%al
                a = (r[2] & 0xFF); b = (r[0] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                r[0] = (r[0] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4012ca;
            }
            0x4012ca => {
                // cmp    $0xff,%al
                a = (255); b = (r[0] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4012cc;
            }
            0x4012cc => {
                // mov    %eax,%esi
                r[6] = r[0] & 0xFFFFFFFF;
                pc = 0x4012ce;
            }
            0x4012ce => {
                // jne    4012da <_main+0x16a>
                pc = if !zf { 0x4012da } else { 0x4012d0 };
            }
            0x4012d0 => {
                // mov    %edi,%edx
                r[2] = r[7] & 0xFFFFFFFF;
                pc = 0x4012d2;
            }
            0x4012d2 => {
                // test   %dl,%dl
                v = ((r[2] & 0xFF)) & ((r[2] & 0xFF));
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x4012d4;
            }
            0x4012d4 => {
                // je     4016b0 <_main+0x540>
                pc = if zf { 0x4016b0 } else { 0x4012da };
            }
            0x4012da => {
                // mov    $0x1,%edx
                r[2] = (1) & 0xFFFFFFFF;
                pc = 0x4012df;
            }
            0x4012df => {
                // xor    %eax,%eax
                v = (r[0]) ^ (r[0]);
                r[0] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4012e1;
            }
            0x4012e1 => {
                // sub    %al,%bl
                a = (r[0] & 0xFF); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                r[3] = (r[3] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4012e3;
            }
            0x4012e3 => {
                // cmp    $0xff,%bl
                a = (255); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4012e6;
            }
            0x4012e6 => {
                // jne    4012f0 <_main+0x180>
                pc = if !zf { 0x4012f0 } else { 0x4012e8 };
            }
            0x4012e8 => {
                // test   %dl,%dl
                v = ((r[2] & 0xFF)) & ((r[2] & 0xFF));
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x4012ea;
            }
            0x4012ea => {
                // je     4016c1 <_main+0x551>
                pc = if zf { 0x4016c1 } else { 0x4012f0 };
            }
            0x4012f0 => {
                // cmp    $0x28,%bl
                a = (40); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4012f3;
            }
            0x4012f3 => {
                // setbe  %al
                v = if cf || zf { 1 } else { 0 };
                r[0] = (r[0] & !0xFF) | (v & 0xFF);
                pc = 0x4012f6;
            }
            0x4012f6 => {
                // sub    $0x29,%ebx
                a = (41); b = r[3];
                cf = b < a;
                v = b.wrapping_sub(a) & 0xffffffff;
                r[3] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                pc = 0x4012f9;
            }
            0x4012f9 => {
                // test   $0x1,%al
                v = ((1)) & ((r[0] & 0xFF));
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x4012fb;
            }
            0x4012fb => {
                // mov    %bl,0x2b(%esp)
                st8(&mut m, r[4] + (43), (r[3] & 0xFF));
                pc = 0x4012ff;
            }
            0x4012ff => {
                // sete   %dl
                v = if zf { 1 } else { 0 };
                r[2] = (r[2] & !0xFF) | (v & 0xFF);
                pc = 0x401302;
            }
            0x401302 => {
                // sub    %al,%cl
                a = (r[0] & 0xFF); b = (r[1] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                r[1] = (r[1] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x401304;
            }
            0x401304 => {
                // cmp    $0xff,%cl
                a = (255); b = (r[1] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x401307;
            }
            0x401307 => {
                // jne    401311 <_main+0x1a1>
                pc = if !zf { 0x401311 } else { 0x401309 };
            }
            0x401309 => {
                // test   %dl,%dl
                v = ((r[2] & 0xFF)) & ((r[2] & 0xFF));
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x40130b;
            }
            0x40130b => {
                // je     4016d2 <_main+0x562>
                pc = if zf { 0x4016d2 } else { 0x401311 };
            }
            0x401311 => {
                // cmp    $0xd3,%cl
                a = (211); b = (r[1] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x401314;
            }
            0x401314 => {
                // setbe  %al
                v = if cf || zf { 1 } else { 0 };
                r[0] = (r[0] & !0xFF) | (v & 0xFF);
                pc = 0x401317;
            }
            0x401317 => {
                // add    $0x2c,%ecx
                a = (44); b = r[1];
                cf = (a as u64 + b as u64) > 4294967295;
                v = a.wrapping_add(b) & 0xffffffff;
                r[1] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                pc = 0x40131a;
            }
            0x40131a => {
                // test   $0x1,%al
                v = ((1)) & ((r[0] & 0xFF));
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x40131c;
            }
            0x40131c => {
                // mov    %cl,0x2a(%esp)
                st8(&mut m, r[4] + (42), (r[1] & 0xFF));
                pc = 0x401320;
            }
            0x401320 => {
                // sete   %dl
                v = if zf { 1 } else { 0 };
                r[2] = (r[2] & !0xFF) | (v & 0xFF);
                pc = 0x401323;
            }
            0x401323 => {
                // movzbl 0x2e(%esp),%ecx
                r[1] = ld8(&m, r[4] + (46)) & 0xFFFFFFFF;
                pc = 0x401328;
            }
            0x401328 => {
                // sub    %al,%cl
                a = (r[0] & 0xFF); b = (r[1] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                r[1] = (r[1] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x40132a;
            }
            0x40132a => {
                // cmp    $0xff,%cl
                a = (255); b = (r[1] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x40132d;
            }
            0x40132d => {
                // mov    %ecx,%eax
                r[0] = r[1] & 0xFFFFFFFF;
                pc = 0x40132f;
            }
            0x40132f => {
                // jne    401339 <_main+0x1c9>
                pc = if !zf { 0x401339 } else { 0x401331 };
            }
            0x401331 => {
                // test   %dl,%dl
                v = ((r[2] & 0xFF)) & ((r[2] & 0xFF));
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x401333;
            }
            0x401333 => {
                // je     4016e3 <_main+0x573>
                pc = if zf { 0x4016e3 } else { 0x401339 };
            }
            0x401339 => {
                // cmp    $0x7a,%al
                a = (122); b = (r[0] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x40133b;
            }
            0x40133b => {
                // setbe  %dl
                v = if cf || zf { 1 } else { 0 };
                r[2] = (r[2] & !0xFF) | (v & 0xFF);
                pc = 0x40133e;
            }
            0x40133e => {
                // sub    $0x7b,%eax
                a = (123); b = r[0];
                cf = b < a;
                v = b.wrapping_sub(a) & 0xffffffff;
                r[0] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                pc = 0x401341;
            }
            0x401341 => {
                // test   $0x1,%dl
                v = ((1)) & ((r[2] & 0xFF));
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x401344;
            }
            0x401344 => {
                // mov    %al,0x2e(%esp)
                st8(&mut m, r[4] + (46), (r[0] & 0xFF));
                pc = 0x401348;
            }
            0x401348 => {
                // sete   %al
                v = if zf { 1 } else { 0 };
                r[0] = (r[0] & !0xFF) | (v & 0xFF);
                pc = 0x40134b;
            }
            0x40134b => {
                // movzbl 0x27(%esp),%ebx
                r[3] = ld8(&m, r[4] + (39)) & 0xFFFFFFFF;
                pc = 0x401350;
            }
            0x401350 => {
                // sub    %dl,%bl
                a = (r[2] & 0xFF); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                r[3] = (r[3] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x401352;
            }
            0x401352 => {
                // cmp    $0xff,%bl
                a = (255); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x401355;
            }
            0x401355 => {
                // mov    %ebx,%edx
                r[2] = r[3] & 0xFFFFFFFF;
                pc = 0x401357;
            }
            0x401357 => {
                // jne    401361 <_main+0x1f1>
                pc = if !zf { 0x401361 } else { 0x401359 };
            }
            0x401359 => {
                // test   %al,%al
                v = ((r[0] & 0xFF)) & ((r[0] & 0xFF));
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x40135b;
            }
            0x40135b => {
                // je     4016f4 <_main+0x584>
                pc = if zf { 0x4016f4 } else { 0x401361 };
            }
            0x401361 => {
                // cmp    $0x73,%dl
                a = (115); b = (r[2] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x401364;
            }
            0x401364 => {
                // setbe  %al
                v = if cf || zf { 1 } else { 0 };
                r[0] = (r[0] & !0xFF) | (v & 0xFF);
                pc = 0x401367;
            }
            0x401367 => {
                // sub    $0x74,%edx
                a = (116); b = r[2];
                cf = b < a;
                v = b.wrapping_sub(a) & 0xffffffff;
                r[2] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                pc = 0x40136a;
            }
            0x40136a => {
                // test   $0x1,%al
                v = ((1)) & ((r[0] & 0xFF));
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x40136c;
            }
            0x40136c => {
                // sete   %cl
                v = if zf { 1 } else { 0 };
                r[1] = (r[1] & !0xFF) | (v & 0xFF);
                pc = 0x40136f;
            }
            0x40136f => {
                // movzbl 0x28(%esp),%ebx
                r[3] = ld8(&m, r[4] + (40)) & 0xFFFFFFFF;
                pc = 0x401374;
            }
            0x401374 => {
                // sub    %al,%bl
                a = (r[0] & 0xFF); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                r[3] = (r[3] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x401376;
            }
            0x401376 => {
                // cmp    $0xff,%bl
                a = (255); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x401379;
            }
            0x401379 => {
                // mov    %ebx,%eax
                r[0] = r[3] & 0xFFFFFFFF;
                pc = 0x40137b;
            }
            0x40137b => {
                // jne    401385 <_main+0x215>
                pc = if !zf { 0x401385 } else { 0x40137d };
            }
            0x40137d => {
                // test   %cl,%cl
                v = ((r[1] & 0xFF)) & ((r[1] & 0xFF));
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x40137f;
            }
            0x40137f => {
                // je     401705 <_main+0x595>
                pc = if zf { 0x401705 } else { 0x401385 };
            }
            0x401385 => {
                // cmp    $0x4d,%al
                a = (77); b = (r[0] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x401387;
            }
            0x401387 => {
                // setbe  %cl
                v = if cf || zf { 1 } else { 0 };
                r[1] = (r[1] & !0xFF) | (v & 0xFF);
                pc = 0x40138a;
            }
            0x40138a => {
                // sub    $0x4e,%eax
                a = (78); b = r[0];
                cf = b < a;
                v = b.wrapping_sub(a) & 0xffffffff;
                r[0] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                pc = 0x40138d;
            }
            0x40138d => {
                // test   $0x1,%cl
                v = ((1)) & ((r[1] & 0xFF));
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x401390;
            }
            0x401390 => {
                // mov    %ecx,%edi
                r[7] = r[1] & 0xFFFFFFFF;
                pc = 0x401392;
            }
            0x401392 => {
                // sete   0x28(%esp)
                v = if zf { 1 } else { 0 };
                st8(&mut m, r[4] + (40), v);
                pc = 0x401397;
            }
            0x401397 => {
                // movzbl 0x2f(%esp),%ecx
                r[1] = ld8(&m, r[4] + (47)) & 0xFFFFFFFF;
                pc = 0x40139c;
            }
            0x40139c => {
                // mov    %edi,%ebx
                r[3] = r[7] & 0xFFFFFFFF;
                pc = 0x40139e;
            }
            0x40139e => {
                // sub    %bl,%cl
                a = (r[3] & 0xFF); b = (r[1] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                r[1] = (r[1] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4013a0;
            }
            0x4013a0 => {
                // cmp    $0xff,%cl
                a = (255); b = (r[1] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4013a3;
            }
            0x4013a3 => {
                // mov    %ecx,%edi
                r[7] = r[1] & 0xFFFFFFFF;
                pc = 0x4013a5;
            }
            0x4013a5 => {
                // jne    4013b2 <_main+0x242>
                pc = if !zf { 0x4013b2 } else { 0x4013a7 };
            }
            0x4013a7 => {
                // cmpb   $0x0,0x28(%esp)
                a = (0); b = ld8(&m, r[4] + (40));
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4013ac;
            }
            0x4013ac => {
                // je     401720 <_main+0x5b0>
                pc = if zf { 0x401720 } else { 0x4013b2 };
            }
            0x4013b2 => {
                // mov    %edi,%ecx
                r[1] = r[7] & 0xFFFFFFFF;
                pc = 0x4013b4;
            }
            0x4013b4 => {
                // cmp    $0x5c,%cl
                a = (92); b = (r[1] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4013b7;
            }
            0x4013b7 => {
                // setbe  %bl
                v = if cf || zf { 1 } else { 0 };
                r[3] = (r[3] & !0xFF) | (v & 0xFF);
                pc = 0x4013ba;
            }
            0x4013ba => {
                // lea    -0x5d(%edi),%ecx
                r[1] = (r[7] + (4294967203)) & 0xFFFFFFFF & 0xFFFFFFFF;
                pc = 0x4013bd;
            }
            0x4013bd => {
                // test   $0x1,%bl
                v = ((1)) & ((r[3] & 0xFF));
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x4013c0;
            }
            0x4013c0 => {
                // mov    %cl,0x2f(%esp)
                st8(&mut m, r[4] + (47), (r[1] & 0xFF));
                pc = 0x4013c4;
            }
            0x4013c4 => {
                // mov    %ebx,%edi
                r[7] = r[3] & 0xFFFFFFFF;
                pc = 0x4013c6;
            }
            0x4013c6 => {
                // sete   0x28(%esp)
                v = if zf { 1 } else { 0 };
                st8(&mut m, r[4] + (40), v);
                pc = 0x4013cb;
            }
            0x4013cb => {
                // movzbl 0x26(%esp),%ebx
                r[3] = ld8(&m, r[4] + (38)) & 0xFFFFFFFF;
                pc = 0x4013d0;
            }
            0x4013d0 => {
                // mov    %edi,%ecx
                r[1] = r[7] & 0xFFFFFFFF;
                pc = 0x4013d2;
            }
            0x4013d2 => {
                // sub    %cl,%bl
                a = (r[1] & 0xFF); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                r[3] = (r[3] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4013d4;
            }
            0x4013d4 => {
                // cmp    $0xff,%bl
                a = (255); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4013d7;
            }
            0x4013d7 => {
                // mov    %ebx,%edi
                r[7] = r[3] & 0xFFFFFFFF;
                pc = 0x4013d9;
            }
            0x4013d9 => {
                // jne    4013e6 <_main+0x276>
                pc = if !zf { 0x4013e6 } else { 0x4013db };
            }
            0x4013db => {
                // cmpb   $0x0,0x28(%esp)
                a = (0); b = ld8(&m, r[4] + (40));
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4013e0;
            }
            0x4013e0 => {
                // je     401734 <_main+0x5c4>
                pc = if zf { 0x401734 } else { 0x4013e6 };
            }
            0x4013e6 => {
                // mov    %edi,%ebx
                r[3] = r[7] & 0xFFFFFFFF;
                pc = 0x4013e8;
            }
            0x4013e8 => {
                // cmp    $0x69,%bl
                a = (105); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4013eb;
            }
            0x4013eb => {
                // setbe  %bl
                v = if cf || zf { 1 } else { 0 };
                r[3] = (r[3] & !0xFF) | (v & 0xFF);
                pc = 0x4013ee;
            }
            0x4013ee => {
                // lea    -0x6a(%edi),%ecx
                r[1] = (r[7] + (4294967190)) & 0xFFFFFFFF & 0xFFFFFFFF;
                pc = 0x4013f1;
            }
            0x4013f1 => {
                // test   $0x1,%bl
                v = ((1)) & ((r[3] & 0xFF));
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x4013f4;
            }
            0x4013f4 => {
                // mov    %cl,0x26(%esp)
                st8(&mut m, r[4] + (38), (r[1] & 0xFF));
                pc = 0x4013f8;
            }
            0x4013f8 => {
                // mov    %ebx,%edi
                r[7] = r[3] & 0xFFFFFFFF;
                pc = 0x4013fa;
            }
            0x4013fa => {
                // sete   0x28(%esp)
                v = if zf { 1 } else { 0 };
                st8(&mut m, r[4] + (40), v);
                pc = 0x4013ff;
            }
            0x4013ff => {
                // movzbl 0x25(%esp),%ebx
                r[3] = ld8(&m, r[4] + (37)) & 0xFFFFFFFF;
                pc = 0x401404;
            }
            0x401404 => {
                // mov    %edi,%ecx
                r[1] = r[7] & 0xFFFFFFFF;
                pc = 0x401406;
            }
            0x401406 => {
                // sub    %cl,%bl
                a = (r[1] & 0xFF); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                r[3] = (r[3] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x401408;
            }
            0x401408 => {
                // cmp    $0xff,%bl
                a = (255); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x40140b;
            }
            0x40140b => {
                // mov    %ebx,%edi
                r[7] = r[3] & 0xFFFFFFFF;
                pc = 0x40140d;
            }
            0x40140d => {
                // jne    40141a <_main+0x2aa>
                pc = if !zf { 0x40141a } else { 0x40140f };
            }
            0x40140f => {
                // cmpb   $0x0,0x28(%esp)
                a = (0); b = ld8(&m, r[4] + (40));
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x401414;
            }
            0x401414 => {
                // je     401748 <_main+0x5d8>
                pc = if zf { 0x401748 } else { 0x40141a };
            }
            0x40141a => {
                // mov    %edi,%ebx
                r[3] = r[7] & 0xFFFFFFFF;
                pc = 0x40141c;
            }
            0x40141c => {
                // cmp    $0x66,%bl
                a = (102); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x40141f;
            }
            0x40141f => {
                // setbe  %bl
                v = if cf || zf { 1 } else { 0 };
                r[3] = (r[3] & !0xFF) | (v & 0xFF);
                pc = 0x401422;
            }
            0x401422 => {
                // lea    -0x67(%edi),%ecx
                r[1] = (r[7] + (4294967193)) & 0xFFFFFFFF & 0xFFFFFFFF;
                pc = 0x401425;
            }
            0x401425 => {
                // test   $0x1,%bl
                v = ((1)) & ((r[3] & 0xFF));
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x401428;
            }
            0x401428 => {
                // mov    %cl,0x25(%esp)
                st8(&mut m, r[4] + (37), (r[1] & 0xFF));
                pc = 0x40142c;
            }
            0x40142c => {
                // mov    %ebx,%edi
                r[7] = r[3] & 0xFFFFFFFF;
                pc = 0x40142e;
            }
            0x40142e => {
                // sete   0x28(%esp)
                v = if zf { 1 } else { 0 };
                st8(&mut m, r[4] + (40), v);
                pc = 0x401433;
            }
            0x401433 => {
                // movzbl 0x21(%esp),%ebx
                r[3] = ld8(&m, r[4] + (33)) & 0xFFFFFFFF;
                pc = 0x401438;
            }
            0x401438 => {
                // mov    %edi,%ecx
                r[1] = r[7] & 0xFFFFFFFF;
                pc = 0x40143a;
            }
            0x40143a => {
                // sub    %cl,%bl
                a = (r[1] & 0xFF); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                r[3] = (r[3] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x40143c;
            }
            0x40143c => {
                // cmp    $0xff,%bl
                a = (255); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x40143f;
            }
            0x40143f => {
                // mov    %ebx,%edi
                r[7] = r[3] & 0xFFFFFFFF;
                pc = 0x401441;
            }
            0x401441 => {
                // jne    40144e <_main+0x2de>
                pc = if !zf { 0x40144e } else { 0x401443 };
            }
            0x401443 => {
                // cmpb   $0x0,0x28(%esp)
                a = (0); b = ld8(&m, r[4] + (40));
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x401448;
            }
            0x401448 => {
                // je     401760 <_main+0x5f0>
                pc = if zf { 0x401760 } else { 0x40144e };
            }
            0x40144e => {
                // mov    %edi,%ebx
                r[3] = r[7] & 0xFFFFFFFF;
                pc = 0x401450;
            }
            0x401450 => {
                // cmp    $0x6c,%bl
                a = (108); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x401453;
            }
            0x401453 => {
                // setbe  %bl
                v = if cf || zf { 1 } else { 0 };
                r[3] = (r[3] & !0xFF) | (v & 0xFF);
                pc = 0x401456;
            }
            0x401456 => {
                // lea    -0x6d(%edi),%ecx
                r[1] = (r[7] + (4294967187)) & 0xFFFFFFFF & 0xFFFFFFFF;
                pc = 0x401459;
            }
            0x401459 => {
                // test   $0x1,%bl
                v = ((1)) & ((r[3] & 0xFF));
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x40145c;
            }
            0x40145c => {
                // mov    %cl,0x21(%esp)
                st8(&mut m, r[4] + (33), (r[1] & 0xFF));
                pc = 0x401460;
            }
            0x401460 => {
                // mov    %ebx,%edi
                r[7] = r[3] & 0xFFFFFFFF;
                pc = 0x401462;
            }
            0x401462 => {
                // sete   0x28(%esp)
                v = if zf { 1 } else { 0 };
                st8(&mut m, r[4] + (40), v);
                pc = 0x401467;
            }
            0x401467 => {
                // movzbl 0x24(%esp),%ebx
                r[3] = ld8(&m, r[4] + (36)) & 0xFFFFFFFF;
                pc = 0x40146c;
            }
            0x40146c => {
                // mov    %edi,%ecx
                r[1] = r[7] & 0xFFFFFFFF;
                pc = 0x40146e;
            }
            0x40146e => {
                // sub    %cl,%bl
                a = (r[1] & 0xFF); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                r[3] = (r[3] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x401470;
            }
            0x401470 => {
                // cmp    $0xff,%bl
                a = (255); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x401473;
            }
            0x401473 => {
                // mov    %ebx,%edi
                r[7] = r[3] & 0xFFFFFFFF;
                pc = 0x401475;
            }
            0x401475 => {
                // jne    401482 <_main+0x312>
                pc = if !zf { 0x401482 } else { 0x401477 };
            }
            0x401477 => {
                // cmpb   $0x0,0x28(%esp)
                a = (0); b = ld8(&m, r[4] + (40));
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x40147c;
            }
            0x40147c => {
                // je     401774 <_main+0x604>
                pc = if zf { 0x401774 } else { 0x401482 };
            }
            0x401482 => {
                // mov    %edi,%ebx
                r[3] = r[7] & 0xFFFFFFFF;
                pc = 0x401484;
            }
            0x401484 => {
                // cmp    $0x52,%bl
                a = (82); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x401487;
            }
            0x401487 => {
                // setbe  %bl
                v = if cf || zf { 1 } else { 0 };
                r[3] = (r[3] & !0xFF) | (v & 0xFF);
                pc = 0x40148a;
            }
            0x40148a => {
                // lea    -0x53(%edi),%ecx
                r[1] = (r[7] + (4294967213)) & 0xFFFFFFFF & 0xFFFFFFFF;
                pc = 0x40148d;
            }
            0x40148d => {
                // test   $0x1,%bl
                v = ((1)) & ((r[3] & 0xFF));
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x401490;
            }
            0x401490 => {
                // mov    %cl,0x24(%esp)
                st8(&mut m, r[4] + (36), (r[1] & 0xFF));
                pc = 0x401494;
            }
            0x401494 => {
                // mov    %ebx,%edi
                r[7] = r[3] & 0xFFFFFFFF;
                pc = 0x401496;
            }
            0x401496 => {
                // sete   0x28(%esp)
                v = if zf { 1 } else { 0 };
                st8(&mut m, r[4] + (40), v);
                pc = 0x40149b;
            }
            0x40149b => {
                // movzbl 0x23(%esp),%ebx
                r[3] = ld8(&m, r[4] + (35)) & 0xFFFFFFFF;
                pc = 0x4014a0;
            }
            0x4014a0 => {
                // mov    %edi,%ecx
                r[1] = r[7] & 0xFFFFFFFF;
                pc = 0x4014a2;
            }
            0x4014a2 => {
                // sub    %cl,%bl
                a = (r[1] & 0xFF); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                r[3] = (r[3] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4014a4;
            }
            0x4014a4 => {
                // cmp    $0xff,%bl
                a = (255); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4014a7;
            }
            0x4014a7 => {
                // mov    %ebx,%edi
                r[7] = r[3] & 0xFFFFFFFF;
                pc = 0x4014a9;
            }
            0x4014a9 => {
                // jne    4014b6 <_main+0x346>
                pc = if !zf { 0x4014b6 } else { 0x4014ab };
            }
            0x4014ab => {
                // cmpb   $0x0,0x28(%esp)
                a = (0); b = ld8(&m, r[4] + (40));
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4014b0;
            }
            0x4014b0 => {
                // je     401788 <_main+0x618>
                pc = if zf { 0x401788 } else { 0x4014b6 };
            }
            0x4014b6 => {
                // mov    %edi,%ebx
                r[3] = r[7] & 0xFFFFFFFF;
                pc = 0x4014b8;
            }
            0x4014b8 => {
                // cmp    $0x8b,%bl
                a = (139); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4014bb;
            }
            0x4014bb => {
                // setbe  %bl
                v = if cf || zf { 1 } else { 0 };
                r[3] = (r[3] & !0xFF) | (v & 0xFF);
                pc = 0x4014be;
            }
            0x4014be => {
                // lea    0x74(%edi),%ecx
                r[1] = (r[7] + (116)) & 0xFFFFFFFF & 0xFFFFFFFF;
                pc = 0x4014c1;
            }
            0x4014c1 => {
                // test   $0x1,%bl
                v = ((1)) & ((r[3] & 0xFF));
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x4014c4;
            }
            0x4014c4 => {
                // mov    %cl,0x23(%esp)
                st8(&mut m, r[4] + (35), (r[1] & 0xFF));
                pc = 0x4014c8;
            }
            0x4014c8 => {
                // mov    %ebx,%edi
                r[7] = r[3] & 0xFFFFFFFF;
                pc = 0x4014ca;
            }
            0x4014ca => {
                // sete   0x28(%esp)
                v = if zf { 1 } else { 0 };
                st8(&mut m, r[4] + (40), v);
                pc = 0x4014cf;
            }
            0x4014cf => {
                // movzbl 0x22(%esp),%ebx
                r[3] = ld8(&m, r[4] + (34)) & 0xFFFFFFFF;
                pc = 0x4014d4;
            }
            0x4014d4 => {
                // mov    %edi,%ecx
                r[1] = r[7] & 0xFFFFFFFF;
                pc = 0x4014d6;
            }
            0x4014d6 => {
                // sub    %cl,%bl
                a = (r[1] & 0xFF); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                r[3] = (r[3] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4014d8;
            }
            0x4014d8 => {
                // cmp    $0xff,%bl
                a = (255); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4014db;
            }
            0x4014db => {
                // mov    %ebx,%edi
                r[7] = r[3] & 0xFFFFFFFF;
                pc = 0x4014dd;
            }
            0x4014dd => {
                // jne    4014ea <_main+0x37a>
                pc = if !zf { 0x4014ea } else { 0x4014df };
            }
            0x4014df => {
                // cmpb   $0x0,0x28(%esp)
                a = (0); b = ld8(&m, r[4] + (40));
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4014e4;
            }
            0x4014e4 => {
                // je     4017a0 <_main+0x630>
                pc = if zf { 0x4017a0 } else { 0x4014ea };
            }
            0x4014ea => {
                // mov    %edi,%ebx
                r[3] = r[7] & 0xFFFFFFFF;
                pc = 0x4014ec;
            }
            0x4014ec => {
                // cmp    $0x52,%bl
                a = (82); b = (r[3] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x4014ef;
            }
            0x4014ef => {
                // setbe  %cl
                v = if cf || zf { 1 } else { 0 };
                r[1] = (r[1] & !0xFF) | (v & 0xFF);
                pc = 0x4014f2;
            }
            0x4014f2 => {
                // lea    -0x53(%edi),%ebx
                r[3] = (r[7] + (4294967213)) & 0xFFFFFFFF & 0xFFFFFFFF;
                pc = 0x4014f5;
            }
            0x4014f5 => {
                // test   $0x1,%cl
                v = ((1)) & ((r[1] & 0xFF));
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x4014f8;
            }
            0x4014f8 => {
                // mov    %bl,0x22(%esp)
                st8(&mut m, r[4] + (34), (r[3] & 0xFF));
                pc = 0x4014fc;
            }
            0x4014fc => {
                // mov    %ecx,%edi
                r[7] = r[1] & 0xFFFFFFFF;
                pc = 0x4014fe;
            }
            0x4014fe => {
                // sete   0x27(%esp)
                v = if zf { 1 } else { 0 };
                st8(&mut m, r[4] + (39), v);
                pc = 0x401503;
            }
            0x401503 => {
                // movzbl 0x2d(%esp),%ecx
                r[1] = ld8(&m, r[4] + (45)) & 0xFFFFFFFF;
                pc = 0x401508;
            }
            0x401508 => {
                // mov    %edi,%ebx
                r[3] = r[7] & 0xFFFFFFFF;
                pc = 0x40150a;
            }
            0x40150a => {
                // sub    %bl,%cl
                a = (r[3] & 0xFF); b = (r[1] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                r[1] = (r[1] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x40150c;
            }
            0x40150c => {
                // cmp    $0xff,%cl
                a = (255); b = (r[1] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x40150f;
            }
            0x40150f => {
                // mov    %cl,0x28(%esp)
                st8(&mut m, r[4] + (40), (r[1] & 0xFF));
                pc = 0x401513;
            }
            0x401513 => {
                // jne    401526 <_main+0x3b6>
                pc = if !zf { 0x401526 } else { 0x401515 };
            }
            0x401515 => {
                // cmpb   $0x0,0x27(%esp)
                a = (0); b = ld8(&m, r[4] + (39));
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x40151a;
            }
            0x40151a => {
                // mov    $0xffffff83,%edi
                r[7] = (4294967171) & 0xFFFFFFFF;
                pc = 0x40151f;
            }
            0x40151f => {
                // movb   $0x83,0x2d(%esp)
                st8(&mut m, r[4] + (45), (131));
                pc = 0x401524;
            }
            0x401524 => {
                // je     401534 <_main+0x3c4>
                pc = if zf { 0x401534 } else { 0x401526 };
            }
            0x401526 => {
                // movzbl 0x28(%esp),%ecx
                r[1] = ld8(&m, r[4] + (40)) & 0xFFFFFFFF;
                pc = 0x40152b;
            }
            0x40152b => {
                // lea    -0x7c(%ecx),%edi
                r[7] = (r[1] + (4294967172)) & 0xFFFFFFFF & 0xFFFFFFFF;
                pc = 0x40152e;
            }
            0x40152e => {
                // mov    %edi,%ebx
                r[3] = r[7] & 0xFFFFFFFF;
                pc = 0x401530;
            }
            0x401530 => {
                // mov    %bl,0x2d(%esp)
                st8(&mut m, r[4] + (45), (r[3] & 0xFF));
                pc = 0x401534;
            }
            0x401534 => {
                // subl   $0x1,0x1c(%esp)
                a = (1); b = ld32(&m, r[4] + (28));
                cf = b < a;
                v = b.wrapping_sub(a) & 0xffffffff;
                st32(&mut m, r[4] + (28), v);
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                pc = 0x401539;
            }
            0x401539 => {
                // je     4017b4 <_main+0x644>
                pc = if zf { 0x4017b4 } else { 0x40153f };
            }
            0x40153f => {
                // xor    $0xffffffb7,%eax
                v = ((4294967223)) ^ (r[0]);
                r[0] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x401542;
            }
            0x401542 => {
                // movzbl 0x2c(%esp),%ebx
                r[3] = ld8(&m, r[4] + (44)) & 0xFFFFFFFF;
                pc = 0x401547;
            }
            0x401547 => {
                // xor    $0xffffffa5,%edx
                v = ((4294967205)) ^ (r[2]);
                r[2] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x40154a;
            }
            0x40154a => {
                // mov    %al,0x28(%esp)
                st8(&mut m, r[4] + (40), (r[0] & 0xFF));
                pc = 0x40154e;
            }
            0x40154e => {
                // movzbl 0x2f(%esp),%eax
                r[0] = ld8(&m, r[4] + (47)) & 0xFFFFFFFF;
                pc = 0x401553;
            }
            0x401553 => {
                // movzbl 0x29(%esp),%ecx
                r[1] = ld8(&m, r[4] + (41)) & 0xFFFFFFFF;
                pc = 0x401558;
            }
            0x401558 => {
                // mov    %dl,0x27(%esp)
                st8(&mut m, r[4] + (39), (r[2] & 0xFF));
                pc = 0x40155c;
            }
            0x40155c => {
                // movzbl 0x26(%esp),%edx
                r[2] = ld8(&m, r[4] + (38)) & 0xFFFFFFFF;
                pc = 0x401561;
            }
            0x401561 => {
                // xor    $0xffffffd6,%ebx
                v = ((4294967254)) ^ (r[3]);
                r[3] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x401564;
            }
            0x401564 => {
                // xor    $0x1f,%eax
                v = ((31)) ^ (r[0]);
                r[0] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x401567;
            }
            0x401567 => {
                // mov    %al,0x2f(%esp)
                st8(&mut m, r[4] + (47), (r[0] & 0xFF));
                pc = 0x40156b;
            }
            0x40156b => {
                // movzbl 0x23(%esp),%eax
                r[0] = ld8(&m, r[4] + (35)) & 0xFFFFFFFF;
                pc = 0x401570;
            }
            0x401570 => {
                // xor    $0x2a,%ecx
                v = ((42)) ^ (r[1]);
                r[1] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x401573;
            }
            0x401573 => {
                // mov    %bl,0x2c(%esp)
                st8(&mut m, r[4] + (44), (r[3] & 0xFF));
                pc = 0x401577;
            }
            0x401577 => {
                // movzbl 0x2b(%esp),%ebx
                r[3] = ld8(&m, r[4] + (43)) & 0xFFFFFFFF;
                pc = 0x40157c;
            }
            0x40157c => {
                // xor    $0x29,%edx
                v = ((41)) ^ (r[2]);
                r[2] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x40157f;
            }
            0x40157f => {
                // mov    %cl,0x20(%esp)
                st8(&mut m, r[4] + (32), (r[1] & 0xFF));
                pc = 0x401583;
            }
            0x401583 => {
                // mov    %esi,%ecx
                r[1] = r[6] & 0xFFFFFFFF;
                pc = 0x401585;
            }
            0x401585 => {
                // xor    $0xffffffa3,%ecx
                v = ((4294967203)) ^ (r[1]);
                r[1] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x401588;
            }
            0x401588 => {
                // xor    $0xffffffc7,%eax
                v = ((4294967239)) ^ (r[0]);
                r[0] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x40158b;
            }
            0x40158b => {
                // mov    %eax,%esi
                r[6] = r[0] & 0xFFFFFFFF;
                pc = 0x40158d;
            }
            0x40158d => {
                // movzbl 0x22(%esp),%eax
                r[0] = ld8(&m, r[4] + (34)) & 0xFFFFFFFF;
                pc = 0x401592;
            }
            0x401592 => {
                // xor    $0x7c,%ebx
                v = ((124)) ^ (r[3]);
                r[3] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x401595;
            }
            0x401595 => {
                // mov    %cl,0x29(%esp)
                st8(&mut m, r[4] + (41), (r[1] & 0xFF));
                pc = 0x401599;
            }
            0x401599 => {
                // movzbl 0x2a(%esp),%ecx
                r[1] = ld8(&m, r[4] + (42)) & 0xFFFFFFFF;
                pc = 0x40159e;
            }
            0x40159e => {
                // mov    %bl,0x2b(%esp)
                st8(&mut m, r[4] + (43), (r[3] & 0xFF));
                pc = 0x4015a2;
            }
            0x4015a2 => {
                // movzbl 0x2e(%esp),%ebx
                r[3] = ld8(&m, r[4] + (46)) & 0xFFFFFFFF;
                pc = 0x4015a7;
            }
            0x4015a7 => {
                // mov    %dl,0x26(%esp)
                st8(&mut m, r[4] + (38), (r[2] & 0xFF));
                pc = 0x4015ab;
            }
            0x4015ab => {
                // movzbl 0x25(%esp),%edx
                r[2] = ld8(&m, r[4] + (37)) & 0xFFFFFFFF;
                pc = 0x4015b0;
            }
            0x4015b0 => {
                // xor    $0xffffff95,%eax
                v = ((4294967189)) ^ (r[0]);
                r[0] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4015b3;
            }
            0x4015b3 => {
                // mov    %eax,%edi
                r[7] = r[0] & 0xFFFFFFFF;
                pc = 0x4015b5;
            }
            0x4015b5 => {
                // movzbl 0x2d(%esp),%eax
                r[0] = ld8(&m, r[4] + (45)) & 0xFFFFFFFF;
                pc = 0x4015ba;
            }
            0x4015ba => {
                // xor    $0x3e,%ecx
                v = ((62)) ^ (r[1]);
                r[1] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4015bd;
            }
            0x4015bd => {
                // xor    $0xffffffa6,%ebx
                v = ((4294967206)) ^ (r[3]);
                r[3] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4015c0;
            }
            0x4015c0 => {
                // mov    %cl,0x2a(%esp)
                st8(&mut m, r[4] + (42), (r[1] & 0xFF));
                pc = 0x4015c4;
            }
            0x4015c4 => {
                // movzbl 0x21(%esp),%ecx
                r[1] = ld8(&m, r[4] + (33)) & 0xFFFFFFFF;
                pc = 0x4015c9;
            }
            0x4015c9 => {
                // xor    $0xffffffa9,%edx
                v = ((4294967209)) ^ (r[2]);
                r[2] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4015cc;
            }
            0x4015cc => {
                // mov    %bl,0x2e(%esp)
                st8(&mut m, r[4] + (46), (r[3] & 0xFF));
                pc = 0x4015d0;
            }
            0x4015d0 => {
                // movzbl 0x24(%esp),%ebx
                r[3] = ld8(&m, r[4] + (36)) & 0xFFFFFFFF;
                pc = 0x4015d5;
            }
            0x4015d5 => {
                // xor    $0x5f,%eax
                v = ((95)) ^ (r[0]);
                r[0] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4015d8;
            }
            0x4015d8 => {
                // mov    %al,0x2d(%esp)
                st8(&mut m, r[4] + (45), (r[0] & 0xFF));
                pc = 0x4015dc;
            }
            0x4015dc => {
                // mov    %edi,%eax
                r[0] = r[7] & 0xFFFFFFFF;
                pc = 0x4015de;
            }
            0x4015de => {
                // xor    %al,0x2d(%esp)
                v = ((r[0] & 0xFF)) ^ (ld8(&m, r[4] + (45)));
                st8(&mut m, r[4] + (45), v);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x4015e2;
            }
            0x4015e2 => {
                // xor    %esi,%eax
                v = (r[6]) ^ (r[0]);
                r[0] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4015e4;
            }
            0x4015e4 => {
                // xor    $0x55,%ecx
                v = ((85)) ^ (r[1]);
                r[1] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4015e7;
            }
            0x4015e7 => {
                // xor    $0xffffffdd,%ebx
                v = ((4294967261)) ^ (r[3]);
                r[3] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4015ea;
            }
            0x4015ea => {
                // mov    %al,0x22(%esp)
                st8(&mut m, r[4] + (34), (r[0] & 0xFF));
                pc = 0x4015ee;
            }
            0x4015ee => {
                // mov    %esi,%eax
                r[0] = r[6] & 0xFFFFFFFF;
                pc = 0x4015f0;
            }
            0x4015f0 => {
                // xor    %ebx,%eax
                v = (r[3]) ^ (r[0]);
                r[0] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4015f2;
            }
            0x4015f2 => {
                // xor    %ecx,%ebx
                v = (r[1]) ^ (r[3]);
                r[3] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4015f4;
            }
            0x4015f4 => {
                // xor    %edx,%ecx
                v = (r[2]) ^ (r[1]);
                r[1] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4015f6;
            }
            0x4015f6 => {
                // xor    0x26(%esp),%dl
                v = (ld8(&m, r[4] + (38))) ^ ((r[2] & 0xFF));
                r[2] = (r[2] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x4015fa;
            }
            0x4015fa => {
                // mov    %al,0x23(%esp)
                st8(&mut m, r[4] + (35), (r[0] & 0xFF));
                pc = 0x4015fe;
            }
            0x4015fe => {
                // mov    %bl,0x24(%esp)
                st8(&mut m, r[4] + (36), (r[3] & 0xFF));
                pc = 0x401602;
            }
            0x401602 => {
                // mov    %dl,0x25(%esp)
                st8(&mut m, r[4] + (37), (r[2] & 0xFF));
                pc = 0x401606;
            }
            0x401606 => {
                // movzbl 0x26(%esp),%edx
                r[2] = ld8(&m, r[4] + (38)) & 0xFFFFFFFF;
                pc = 0x40160b;
            }
            0x40160b => {
                // xor    0x2f(%esp),%dl
                v = (ld8(&m, r[4] + (47))) ^ ((r[2] & 0xFF));
                r[2] = (r[2] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x40160f;
            }
            0x40160f => {
                // mov    %cl,0x21(%esp)
                st8(&mut m, r[4] + (33), (r[1] & 0xFF));
                pc = 0x401613;
            }
            0x401613 => {
                // mov    %dl,0x26(%esp)
                st8(&mut m, r[4] + (38), (r[2] & 0xFF));
                pc = 0x401617;
            }
            0x401617 => {
                // movzbl 0x27(%esp),%eax
                r[0] = ld8(&m, r[4] + (39)) & 0xFFFFFFFF;
                pc = 0x40161c;
            }
            0x40161c => {
                // xor    0x2e(%esp),%al
                v = (ld8(&m, r[4] + (46))) ^ ((r[0] & 0xFF));
                r[0] = (r[0] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x401620;
            }
            0x401620 => {
                // movzbl 0x28(%esp),%ebx
                r[3] = ld8(&m, r[4] + (40)) & 0xFFFFFFFF;
                pc = 0x401625;
            }
            0x401625 => {
                // xor    0x27(%esp),%bl
                v = (ld8(&m, r[4] + (39))) ^ ((r[3] & 0xFF));
                r[3] = (r[3] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x401629;
            }
            0x401629 => {
                // movzbl 0x2f(%esp),%ecx
                r[1] = ld8(&m, r[4] + (47)) & 0xFFFFFFFF;
                pc = 0x40162e;
            }
            0x40162e => {
                // mov    %al,0x27(%esp)
                st8(&mut m, r[4] + (39), (r[0] & 0xFF));
                pc = 0x401632;
            }
            0x401632 => {
                // movzbl 0x29(%esp),%eax
                r[0] = ld8(&m, r[4] + (41)) & 0xFFFFFFFF;
                pc = 0x401637;
            }
            0x401637 => {
                // xor    0x28(%esp),%cl
                v = (ld8(&m, r[4] + (40))) ^ ((r[1] & 0xFF));
                r[1] = (r[1] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x40163b;
            }
            0x40163b => {
                // xor    0x2c(%esp),%al
                v = (ld8(&m, r[4] + (44))) ^ ((r[0] & 0xFF));
                r[0] = (r[0] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x40163f;
            }
            0x40163f => {
                // movzbl 0x2e(%esp),%edx
                r[2] = ld8(&m, r[4] + (46)) & 0xFFFFFFFF;
                pc = 0x401644;
            }
            0x401644 => {
                // mov    %cl,0x2f(%esp)
                st8(&mut m, r[4] + (47), (r[1] & 0xFF));
                pc = 0x401648;
            }
            0x401648 => {
                // movzbl 0x2a(%esp),%ecx
                r[1] = ld8(&m, r[4] + (42)) & 0xFFFFFFFF;
                pc = 0x40164d;
            }
            0x40164d => {
                // mov    %bl,0x28(%esp)
                st8(&mut m, r[4] + (40), (r[3] & 0xFF));
                pc = 0x401651;
            }
            0x401651 => {
                // mov    %eax,%esi
                r[6] = r[0] & 0xFFFFFFFF;
                pc = 0x401653;
            }
            0x401653 => {
                // movzbl 0x2b(%esp),%ebx
                r[3] = ld8(&m, r[4] + (43)) & 0xFFFFFFFF;
                pc = 0x401658;
            }
            0x401658 => {
                // movzbl 0x20(%esp),%eax
                r[0] = ld8(&m, r[4] + (32)) & 0xFFFFFFFF;
                pc = 0x40165d;
            }
            0x40165d => {
                // xor    0x2a(%esp),%dl
                v = (ld8(&m, r[4] + (42))) ^ ((r[2] & 0xFF));
                r[2] = (r[2] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x401661;
            }
            0x401661 => {
                // xor    0x29(%esp),%bl
                v = (ld8(&m, r[4] + (41))) ^ ((r[3] & 0xFF));
                r[3] = (r[3] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x401665;
            }
            0x401665 => {
                // xor    0x2b(%esp),%cl
                v = (ld8(&m, r[4] + (43))) ^ ((r[1] & 0xFF));
                r[1] = (r[1] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x401669;
            }
            0x401669 => {
                // cmpb   $0xf4,0x20(%esp)
                a = (244); b = ld8(&m, r[4] + (32));
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x40166e;
            }
            0x40166e => {
                // mov    %dl,0x2e(%esp)
                st8(&mut m, r[4] + (46), (r[2] & 0xFF));
                pc = 0x401672;
            }
            0x401672 => {
                // setbe  %dl
                v = if cf || zf { 1 } else { 0 };
                r[2] = (r[2] & !0xFF) | (v & 0xFF);
                pc = 0x401675;
            }
            0x401675 => {
                // add    $0xb,%eax
                a = (11); b = r[0];
                cf = (a as u64 + b as u64) > 4294967295;
                v = a.wrapping_add(b) & 0xffffffff;
                r[0] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                pc = 0x401678;
            }
            0x401678 => {
                // mov    %al,0x29(%esp)
                st8(&mut m, r[4] + (41), (r[0] & 0xFF));
                pc = 0x40167c;
            }
            0x40167c => {
                // movzbl 0x2c(%esp),%eax
                r[0] = ld8(&m, r[4] + (44)) & 0xFFFFFFFF;
                pc = 0x401681;
            }
            0x401681 => {
                // movzbl %dl,%edi
                r[7] = (r[2] & 0xFF) & 0xFFFFFFFF;
                pc = 0x401684;
            }
            0x401684 => {
                // xor    0x20(%esp),%al
                v = (ld8(&m, r[4] + (32))) ^ ((r[0] & 0xFF));
                r[0] = (r[0] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x401688;
            }
            0x401688 => {
                // sub    %dl,%al
                a = (r[2] & 0xFF); b = (r[0] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                r[0] = (r[0] & !0xFF) | (v & 0xFF);
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x40168a;
            }
            0x40168a => {
                // cmp    $0xff,%al
                a = (255); b = (r[0] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x40168c;
            }
            0x40168c => {
                // je     4012b2 <_main+0x142>
                pc = if zf { 0x4012b2 } else { 0x401692 };
            }
            0x401692 => {
                // cmp    $0xa2,%al
                a = (162); b = (r[0] & 0xFF);
                cf = b < a;
                v = b.wrapping_sub(a) & 0xff;
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                pc = 0x401694;
            }
            0x401694 => {
                // setbe  %dl
                v = if cf || zf { 1 } else { 0 };
                r[2] = (r[2] & !0xFF) | (v & 0xFF);
                pc = 0x401697;
            }
            0x401697 => {
                // add    $0x5d,%eax
                a = (93); b = r[0];
                cf = (a as u64 + b as u64) > 4294967295;
                v = a.wrapping_add(b) & 0xffffffff;
                r[0] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                pc = 0x40169a;
            }
            0x40169a => {
                // test   $0x1,%dl
                v = ((1)) & ((r[2] & 0xFF));
                zf = (v & 0xff) == 0; sf = ((v >> 7) & 1) != 0;
                cf = false;
                pc = 0x40169d;
            }
            0x40169d => {
                // mov    %al,0x2c(%esp)
                st8(&mut m, r[4] + (44), (r[0] & 0xFF));
                pc = 0x4016a1;
            }
            0x4016a1 => {
                // sete   %al
                v = if zf { 1 } else { 0 };
                r[0] = (r[0] & !0xFF) | (v & 0xFF);
                pc = 0x4016a4;
            }
            0x4016a4 => {
                // mov    %eax,%edi
                r[7] = r[0] & 0xFFFFFFFF;
                pc = 0x4016a6;
            }
            0x4016a6 => {
                // jmp    4012c6 <_main+0x156>
                pc = 0x4012c6;
            }
            0x4016ab => {
                // nop
                pc = 0x4016ac;
            }
            0x4016ac => {
                // lea    0x0(%esi,%eiz,1),%esi
                r[6] = (r[6]) & 0xFFFFFFFF & 0xFFFFFFFF;
                pc = 0x4016b0;
            }
            0x4016b0 => {
                // mov    $0xffffffff,%esi
                r[6] = (4294967295) & 0xFFFFFFFF;
                pc = 0x4016b5;
            }
            0x4016b5 => {
                // xor    %edx,%edx
                v = (r[2]) ^ (r[2]);
                r[2] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4016b7;
            }
            0x4016b7 => {
                // mov    $0x1,%eax
                r[0] = (1) & 0xFFFFFFFF;
                pc = 0x4016bc;
            }
            0x4016bc => {
                // jmp    4012e1 <_main+0x171>
                pc = 0x4012e1;
            }
            0x4016c1 => {
                // movb   $0xd6,0x2b(%esp)
                st8(&mut m, r[4] + (43), (214));
                pc = 0x4016c6;
            }
            0x4016c6 => {
                // xor    %edx,%edx
                v = (r[2]) ^ (r[2]);
                r[2] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4016c8;
            }
            0x4016c8 => {
                // mov    $0x1,%eax
                r[0] = (1) & 0xFFFFFFFF;
                pc = 0x4016cd;
            }
            0x4016cd => {
                // jmp    401302 <_main+0x192>
                pc = 0x401302;
            }
            0x4016d2 => {
                // movb   $0x2b,0x2a(%esp)
                st8(&mut m, r[4] + (42), (43));
                pc = 0x4016d7;
            }
            0x4016d7 => {
                // xor    %edx,%edx
                v = (r[2]) ^ (r[2]);
                r[2] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4016d9;
            }
            0x4016d9 => {
                // mov    $0x1,%eax
                r[0] = (1) & 0xFFFFFFFF;
                pc = 0x4016de;
            }
            0x4016de => {
                // jmp    401323 <_main+0x1b3>
                pc = 0x401323;
            }
            0x4016e3 => {
                // movb   $0x84,0x2e(%esp)
                st8(&mut m, r[4] + (46), (132));
                pc = 0x4016e8;
            }
            0x4016e8 => {
                // xor    %eax,%eax
                v = (r[0]) ^ (r[0]);
                r[0] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4016ea;
            }
            0x4016ea => {
                // mov    $0x1,%edx
                r[2] = (1) & 0xFFFFFFFF;
                pc = 0x4016ef;
            }
            0x4016ef => {
                // jmp    40134b <_main+0x1db>
                pc = 0x40134b;
            }
            0x4016f4 => {
                // mov    $0xffffff8b,%edx
                r[2] = (4294967179) & 0xFFFFFFFF;
                pc = 0x4016f9;
            }
            0x4016f9 => {
                // xor    %ecx,%ecx
                v = (r[1]) ^ (r[1]);
                r[1] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4016fb;
            }
            0x4016fb => {
                // mov    $0x1,%eax
                r[0] = (1) & 0xFFFFFFFF;
                pc = 0x401700;
            }
            0x401700 => {
                // jmp    40136f <_main+0x1ff>
                pc = 0x40136f;
            }
            0x401705 => {
                // mov    $0xffffffb1,%eax
                r[0] = (4294967217) & 0xFFFFFFFF;
                pc = 0x40170a;
            }
            0x40170a => {
                // mov    $0x1,%edi
                r[7] = (1) & 0xFFFFFFFF;
                pc = 0x40170f;
            }
            0x40170f => {
                // movb   $0x0,0x28(%esp)
                st8(&mut m, r[4] + (40), (0));
                pc = 0x401714;
            }
            0x401714 => {
                // jmp    401397 <_main+0x227>
                pc = 0x401397;
            }
            0x401719 => {
                // lea    0x0(%esi,%eiz,1),%esi
                r[6] = (r[6]) & 0xFFFFFFFF & 0xFFFFFFFF;
                pc = 0x401720;
            }
            0x401720 => {
                // movb   $0xa2,0x2f(%esp)
                st8(&mut m, r[4] + (47), (162));
                pc = 0x401725;
            }
            0x401725 => {
                // mov    $0x1,%edi
                r[7] = (1) & 0xFFFFFFFF;
                pc = 0x40172a;
            }
            0x40172a => {
                // movb   $0x0,0x28(%esp)
                st8(&mut m, r[4] + (40), (0));
                pc = 0x40172f;
            }
            0x40172f => {
                // jmp    4013cb <_main+0x25b>
                pc = 0x4013cb;
            }
            0x401734 => {
                // movb   $0x95,0x26(%esp)
                st8(&mut m, r[4] + (38), (149));
                pc = 0x401739;
            }
            0x401739 => {
                // mov    $0x1,%edi
                r[7] = (1) & 0xFFFFFFFF;
                pc = 0x40173e;
            }
            0x40173e => {
                // movb   $0x0,0x28(%esp)
                st8(&mut m, r[4] + (40), (0));
                pc = 0x401743;
            }
            0x401743 => {
                // jmp    4013ff <_main+0x28f>
                pc = 0x4013ff;
            }
            0x401748 => {
                // movb   $0x98,0x25(%esp)
                st8(&mut m, r[4] + (37), (152));
                pc = 0x40174d;
            }
            0x40174d => {
                // mov    $0x1,%edi
                r[7] = (1) & 0xFFFFFFFF;
                pc = 0x401752;
            }
            0x401752 => {
                // movb   $0x0,0x28(%esp)
                st8(&mut m, r[4] + (40), (0));
                pc = 0x401757;
            }
            0x401757 => {
                // jmp    401433 <_main+0x2c3>
                pc = 0x401433;
            }
            0x40175c => {
                // lea    0x0(%esi,%eiz,1),%esi
                r[6] = (r[6]) & 0xFFFFFFFF & 0xFFFFFFFF;
                pc = 0x401760;
            }
            0x401760 => {
                // movb   $0x92,0x21(%esp)
                st8(&mut m, r[4] + (33), (146));
                pc = 0x401765;
            }
            0x401765 => {
                // mov    $0x1,%edi
                r[7] = (1) & 0xFFFFFFFF;
                pc = 0x40176a;
            }
            0x40176a => {
                // movb   $0x0,0x28(%esp)
                st8(&mut m, r[4] + (40), (0));
                pc = 0x40176f;
            }
            0x40176f => {
                // jmp    401467 <_main+0x2f7>
                pc = 0x401467;
            }
            0x401774 => {
                // movb   $0xac,0x24(%esp)
                st8(&mut m, r[4] + (36), (172));
                pc = 0x401779;
            }
            0x401779 => {
                // mov    $0x1,%edi
                r[7] = (1) & 0xFFFFFFFF;
                pc = 0x40177e;
            }
            0x40177e => {
                // movb   $0x0,0x28(%esp)
                st8(&mut m, r[4] + (40), (0));
                pc = 0x401783;
            }
            0x401783 => {
                // jmp    40149b <_main+0x32b>
                pc = 0x40149b;
            }
            0x401788 => {
                // movb   $0x73,0x23(%esp)
                st8(&mut m, r[4] + (35), (115));
                pc = 0x40178d;
            }
            0x40178d => {
                // mov    $0x1,%edi
                r[7] = (1) & 0xFFFFFFFF;
                pc = 0x401792;
            }
            0x401792 => {
                // movb   $0x0,0x28(%esp)
                st8(&mut m, r[4] + (40), (0));
                pc = 0x401797;
            }
            0x401797 => {
                // jmp    4014cf <_main+0x35f>
                pc = 0x4014cf;
            }
            0x40179c => {
                // lea    0x0(%esi,%eiz,1),%esi
                r[6] = (r[6]) & 0xFFFFFFFF & 0xFFFFFFFF;
                pc = 0x4017a0;
            }
            0x4017a0 => {
                // movb   $0xac,0x22(%esp)
                st8(&mut m, r[4] + (34), (172));
                pc = 0x4017a5;
            }
            0x4017a5 => {
                // mov    $0x1,%edi
                r[7] = (1) & 0xFFFFFFFF;
                pc = 0x4017aa;
            }
            0x4017aa => {
                // movb   $0x0,0x27(%esp)
                st8(&mut m, r[4] + (39), (0));
                pc = 0x4017af;
            }
            0x4017af => {
                // jmp    401503 <_main+0x393>
                pc = 0x401503;
            }
            0x4017b4 => {
                // movzbl 0x2c(%esp),%ecx
                r[1] = ld8(&m, r[4] + (44)) & 0xFFFFFFFF;
                pc = 0x4017b9;
            }
            0x4017b9 => {
                // mov    %esi,%ebx
                r[3] = r[6] & 0xFFFFFFFF;
                pc = 0x4017bb;
            }
            0x4017bb => {
                // mov    %bl,0x36(%esp)
                st8(&mut m, r[4] + (54), (r[3] & 0xFF));
                pc = 0x4017bf;
            }
            0x4017bf => {
                // movzbl 0x2a(%esp),%ebx
                r[3] = ld8(&m, r[4] + (42)) & 0xFFFFFFFF;
                pc = 0x4017c4;
            }
            0x4017c4 => {
                // mov    %al,0x38(%esp)
                st8(&mut m, r[4] + (56), (r[0] & 0xFF));
                pc = 0x4017c8;
            }
            0x4017c8 => {
                // movzbl 0x26(%esp),%eax
                r[0] = ld8(&m, r[4] + (38)) & 0xFFFFFFFF;
                pc = 0x4017cd;
            }
            0x4017cd => {
                // mov    %dl,0x3f(%esp)
                st8(&mut m, r[4] + (63), (r[2] & 0xFF));
                pc = 0x4017d1;
            }
            0x4017d1 => {
                // movzbl 0x25(%esp),%edx
                r[2] = ld8(&m, r[4] + (37)) & 0xFFFFFFFF;
                pc = 0x4017d6;
            }
            0x4017d6 => {
                // mov    %cl,0x33(%esp)
                st8(&mut m, r[4] + (51), (r[1] & 0xFF));
                pc = 0x4017da;
            }
            0x4017da => {
                // movzbl 0x2b(%esp),%ecx
                r[1] = ld8(&m, r[4] + (43)) & 0xFFFFFFFF;
                pc = 0x4017df;
            }
            0x4017df => {
                // mov    %bl,0x31(%esp)
                st8(&mut m, r[4] + (49), (r[3] & 0xFF));
                pc = 0x4017e3;
            }
            0x4017e3 => {
                // movzbl 0x2f(%esp),%ebx
                r[3] = ld8(&m, r[4] + (47)) & 0xFFFFFFFF;
                pc = 0x4017e8;
            }
            0x4017e8 => {
                // mov    %al,0x37(%esp)
                st8(&mut m, r[4] + (55), (r[0] & 0xFF));
                pc = 0x4017ec;
            }
            0x4017ec => {
                // movzbl 0x23(%esp),%eax
                r[0] = ld8(&m, r[4] + (35)) & 0xFFFFFFFF;
                pc = 0x4017f1;
            }
            0x4017f1 => {
                // mov    %dl,0x30(%esp)
                st8(&mut m, r[4] + (48), (r[2] & 0xFF));
                pc = 0x4017f5;
            }
            0x4017f5 => {
                // movzbl 0x22(%esp),%edx
                r[2] = ld8(&m, r[4] + (34)) & 0xFFFFFFFF;
                pc = 0x4017fa;
            }
            0x4017fa => {
                // mov    %cl,0x34(%esp)
                st8(&mut m, r[4] + (52), (r[1] & 0xFF));
                pc = 0x4017fe;
            }
            0x4017fe => {
                // movzbl 0x2e(%esp),%ecx
                r[1] = ld8(&m, r[4] + (46)) & 0xFFFFFFFF;
                pc = 0x401803;
            }
            0x401803 => {
                // mov    %bl,0x32(%esp)
                st8(&mut m, r[4] + (50), (r[3] & 0xFF));
                pc = 0x401807;
            }
            0x401807 => {
                // movzbl 0x24(%esp),%ebx
                r[3] = ld8(&m, r[4] + (36)) & 0xFFFFFFFF;
                pc = 0x40180c;
            }
            0x40180c => {
                // mov    %al,0x3e(%esp)
                st8(&mut m, r[4] + (62), (r[0] & 0xFF));
                pc = 0x401810;
            }
            0x401810 => {
                // mov    0x30(%esp),%eax
                r[0] = ld32(&m, r[4] + (48)) & 0xFFFFFFFF;
                pc = 0x401814;
            }
            0x401814 => {
                // mov    %dl,0x3d(%esp)
                st8(&mut m, r[4] + (61), (r[2] & 0xFF));
                pc = 0x401818;
            }
            0x401818 => {
                // mov    %cl,0x3b(%esp)
                st8(&mut m, r[4] + (59), (r[1] & 0xFF));
                pc = 0x40181c;
            }
            0x40181c => {
                // movzbl 0x21(%esp),%ecx
                r[1] = ld8(&m, r[4] + (33)) & 0xFFFFFFFF;
                pc = 0x401821;
            }
            0x401821 => {
                // mov    %bl,0x3a(%esp)
                st8(&mut m, r[4] + (58), (r[3] & 0xFF));
                pc = 0x401825;
            }
            0x401825 => {
                // movzbl 0x29(%esp),%ebx
                r[3] = ld8(&m, r[4] + (41)) & 0xFFFFFFFF;
                pc = 0x40182a;
            }
            0x40182a => {
                // mov    %eax,0x40(%esp)
                st32(&mut m, r[4] + (64), r[0]);
                pc = 0x40182e;
            }
            0x40182e => {
                // mov    %cl,0x35(%esp)
                st8(&mut m, r[4] + (53), (r[1] & 0xFF));
                pc = 0x401832;
            }
            0x401832 => {
                // mov    0x34(%esp),%eax
                r[0] = ld32(&m, r[4] + (52)) & 0xFFFFFFFF;
                pc = 0x401836;
            }
            0x401836 => {
                // mov    %edi,%ecx
                r[1] = r[7] & 0xFFFFFFFF;
                pc = 0x401838;
            }
            0x401838 => {
                // mov    %cl,0x39(%esp)
                st8(&mut m, r[4] + (57), (r[1] & 0xFF));
                pc = 0x40183c;
            }
            0x40183c => {
                // mov    %bl,0x3c(%esp)
                st8(&mut m, r[4] + (60), (r[3] & 0xFF));
                pc = 0x401840;
            }
            0x401840 => {
                // mov    %eax,0x44(%esp)
                st32(&mut m, r[4] + (68), r[0]);
                pc = 0x401844;
            }
            0x401844 => {
                // mov    0x38(%esp),%eax
                r[0] = ld32(&m, r[4] + (56)) & 0xFFFFFFFF;
                pc = 0x401848;
            }
            0x401848 => {
                // mov    %eax,0x48(%esp)
                st32(&mut m, r[4] + (72), r[0]);
                pc = 0x40184c;
            }
            0x40184c => {
                // mov    0x3c(%esp),%eax
                r[0] = ld32(&m, r[4] + (60)) & 0xFFFFFFFF;
                pc = 0x401850;
            }
            0x401850 => {
                // mov    0xc(%ebp),%edx
                r[2] = ld32(&m, r[5] + (12)) & 0xFFFFFFFF;
                pc = 0x401853;
            }
            0x401853 => {
                // movl   $0x4060ec,0x4(%esp)
                st32(&mut m, r[4] + (4), (4219116));
                pc = 0x40185b;
            }
            0x40185b => {
                // mov    %eax,0x4c(%esp)
                st32(&mut m, r[4] + (76), r[0]);
                pc = 0x40185f;
            }
            0x40185f => {
                // mov    0x8(%edx),%eax
                r[0] = ld32(&m, r[2] + (8)) & 0xFFFFFFFF;
                pc = 0x401862;
            }
            0x401862 => {
                // mov    %eax,(%esp)
                st32(&mut m, r[4], r[0]);
                pc = 0x401865;
            }
            0x401865 => {
                // call   405630 <_fopen>
                r[4] = r[4].wrapping_sub(4);
                st32(&mut m, r[4], 0x40186a);
                sp = r[4];
                r[0] = 0x500000;
                r[4] = r[4].wrapping_add(4);
                pc = 0x40186a;
            }
            0x40186a => {
                // test   %eax,%eax
                v = (r[0]) & (r[0]);
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x40186c;
            }
            0x40186c => {
                // mov    %eax,%ebx
                r[3] = r[0] & 0xFFFFFFFF;
                pc = 0x40186e;
            }
            0x40186e => {
                // je     4018d8 <_main+0x768>
                pc = if zf { 0x4018d8 } else { 0x401870 };
            }
            0x401870 => {
                // mov    %eax,0xc(%esp)
                st32(&mut m, r[4] + (12), r[0]);
                pc = 0x401874;
            }
            0x401874 => {
                // lea    0x40(%esp),%eax
                r[0] = (r[4] + (64)) & 0xFFFFFFFF & 0xFFFFFFFF;
                pc = 0x401878;
            }
            0x401878 => {
                // movl   $0x1,0x8(%esp)
                st32(&mut m, r[4] + (8), (1));
                pc = 0x401880;
            }
            0x401880 => {
                // movl   $0x10,0x4(%esp)
                st32(&mut m, r[4] + (4), (16));
                pc = 0x401888;
            }
            0x401888 => {
                // mov    %eax,(%esp)
                st32(&mut m, r[4], r[0]);
                pc = 0x40188b;
            }
            0x40188b => {
                // call   405648 <_fwrite>
                r[4] = r[4].wrapping_sub(4);
                st32(&mut m, r[4], 0x401890);
                sp = r[4];
                let p = ld32(&m, sp + 4) as usize;
                let mut o = [0u8; 16];
                o.copy_from_slice(&&m[p..p + 16]);
                res = o;
                r[0] = 1;
                r[4] = r[4].wrapping_add(4);
                pc = 0x401890;
            }
            0x401890 => {
                // mov    %ebx,(%esp)
                st32(&mut m, r[4], r[3]);
                pc = 0x401893;
            }
            0x401893 => {
                // call   405640 <_fclose>
                r[4] = r[4].wrapping_sub(4);
                st32(&mut m, r[4], 0x401898);
                sp = r[4];
                r[0] = 0;
                r[4] = r[4].wrapping_add(4);
                pc = 0x401898;
            }
            0x401898 => {
                // add    $0x64,%esp
                a = (100); b = r[4];
                cf = (a as u64 + b as u64) > 4294967295;
                v = a.wrapping_add(b) & 0xffffffff;
                r[4] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                pc = 0x40189b;
            }
            0x40189b => {
                // xor    %eax,%eax
                v = (r[0]) ^ (r[0]);
                r[0] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x40189d;
            }
            0x40189d => {
                // pop    %ebx
                r[3] = ld32(&m, r[4]) & 0xFFFFFFFF;
                r[4] = r[4].wrapping_add(4);
                pc = 0x40189e;
            }
            0x40189e => {
                // pop    %esi
                r[6] = ld32(&m, r[4]) & 0xFFFFFFFF;
                r[4] = r[4].wrapping_add(4);
                pc = 0x40189f;
            }
            0x40189f => {
                // pop    %edi
                r[7] = ld32(&m, r[4]) & 0xFFFFFFFF;
                r[4] = r[4].wrapping_add(4);
                pc = 0x4018a0;
            }
            0x4018a0 => {
                // mov    %ebp,%esp
                r[4] = r[5] & 0xFFFFFFFF;
                pc = 0x4018a2;
            }
            0x4018a2 => {
                // pop    %ebp
                r[5] = ld32(&m, r[4]) & 0xFFFFFFFF;
                r[4] = r[4].wrapping_add(4);
                pc = 0x4018a3;
            }
            0x4018a3 => {
                // ret
                break;
            }
            0x4018a4 => {
                // movl   $0x4060a0,(%esp)
                st32(&mut m, r[4], (4219040));
                pc = 0x4018ab;
            }
            0x4018ab => {
                // call   405628 <_puts>
                r[4] = r[4].wrapping_sub(4);
                st32(&mut m, r[4], 0x4018b0);
                sp = r[4];
                r[0] = 0;
                r[4] = r[4].wrapping_add(4);
                pc = 0x4018b0;
            }
            0x4018b0 => {
                // add    $0x64,%esp
                a = (100); b = r[4];
                cf = (a as u64 + b as u64) > 4294967295;
                v = a.wrapping_add(b) & 0xffffffff;
                r[4] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                pc = 0x4018b3;
            }
            0x4018b3 => {
                // xor    %eax,%eax
                v = (r[0]) ^ (r[0]);
                r[0] = v & 0xFFFFFFFF;
                zf = (v & 0xffffffff) == 0; sf = ((v >> 31) & 1) != 0;
                cf = false;
                pc = 0x4018b5;
            }
            0x4018b5 => {
                // pop    %ebx
                r[3] = ld32(&m, r[4]) & 0xFFFFFFFF;
                r[4] = r[4].wrapping_add(4);
                pc = 0x4018b6;
            }
            0x4018b6 => {
                // pop    %esi
                r[6] = ld32(&m, r[4]) & 0xFFFFFFFF;
                r[4] = r[4].wrapping_add(4);
                pc = 0x4018b7;
            }
            0x4018b7 => {
                // pop    %edi
                r[7] = ld32(&m, r[4]) & 0xFFFFFFFF;
                r[4] = r[4].wrapping_add(4);
                pc = 0x4018b8;
            }
            0x4018b8 => {
                // mov    %ebp,%esp
                r[4] = r[5] & 0xFFFFFFFF;
                pc = 0x4018ba;
            }
            0x4018ba => {
                // pop    %ebp
                r[5] = ld32(&m, r[4]) & 0xFFFFFFFF;
                r[4] = r[4].wrapping_add(4);
                pc = 0x4018bb;
            }
            0x4018bb => {
                // ret
                break;
            }
            _ => break,
        }
    }
    res
}
