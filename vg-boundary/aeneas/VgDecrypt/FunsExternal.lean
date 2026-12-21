module
public import Aeneas
public import VgDecrypt.Types
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow Error
set_option linter.dupNamespace false
set_option linter.unusedVariables false
open verified_garbage

@[rust_fun "core::option::{core::option::Option<@T>}::filter"]
def core.option.Option.filter
  {T : Type _} {P : Type _} (inst : core.ops.function.FnOnce P T Bool) :
  Option T → P → Result (Option T)
  | none, _ => ok none
  | some x, p => do
    let b ← inst.call_once p x
    if b then ok (some x) else ok none

@[rust_fun "core::ptr::from_ref"]
def core.ptr.from_ref {T : Type _} (x : T) : Result (ConstRawPtr T) := ok ⟨x⟩

/-- Aeneas models a raw pointer as a value of its pointee, so a pointer into a
slice has no model: these stay opaque, and the theorem assumes they return. -/
@[rust_fun "core::slice::{[@T]}::as_ptr"]
axiom core.slice.Slice.as_ptr {T : Type _} : Slice T → Result (ConstRawPtr T)

@[rust_fun "core::slice::{[@T]}::as_mut_ptr"]
axiom core.slice.Slice.as_mut_ptr
  {T : Type _} : Slice T → Result ((MutRawPtr T) × (Slice T))

@[rust_fun "verified_garbage_cpu::{verified_garbage_cpu::Dit<'0>}::assume"]
axiom verified_garbage_cpu.Dit.assume : Result verified_garbage_cpu.Dit

/-- RFC 8439's `P_MAX`, as `VG.Spec.ChaCha20Poly1305.pMax`. -/
def vgPMax : Nat := 2 ^ 38 - 64

/-- The scalar part of `VG.Spec.ChaCha20Poly1305.openToPre`, over the
arguments as Aeneas sees them. -/
abbrev openToPre (len dst_len : Std.Usize) : Prop :=
  dst_len.val = len.val ∧ len.val ≤ vgPMax

/-- What the dispatcher returns when its precondition holds; its value is
the assembly's, which this model leaves unspecified. -/
opaque openToResult : Std.U32

/-- The dispatcher fails (`panic`) exactly when the scalar precondition of
its contract does not hold. -/
@[rust_fun
  "verified_garbage_asm_x86_64::dispatch::chacha20poly1305::vg_chacha20_poly1305_open_to_auto"]
def verified_garbage_asm_x86_64.dispatch.chacha20poly1305.vg_chacha20_poly1305_open_to_auto
  (_dit : verified_garbage_cpu.Dit) (_key : ConstRawPtr (Array Std.U8 32#usize))
  (_nonce : ConstRawPtr (Array Std.U8 12#usize)) (_aad : ConstRawPtr Std.U8)
  (_aad_len : Std.Usize) (_src : ConstRawPtr Std.U8) (len : Std.Usize)
  (_dst : MutRawPtr Std.U8) (dst_len : Std.Usize)
  (_tag : ConstRawPtr (Array Std.U8 16#usize)) : Result Std.U32 :=
  if openToPre len dst_len then ok openToResult else fail .panic
