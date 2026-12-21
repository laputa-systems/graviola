module
public import VgDecrypt.Funs
@[expose] public section
open Aeneas Aeneas.Std Result
open verified_garbage

namespace VgSpike

@[step]
theorem p_max_spec : aead.chacha20poly1305.P_MAX ⦃ p => p.val = vgPMax ⦄ := by
  unfold aead.chacha20poly1305.P_MAX vgPMax
  step*

@[step]
theorem add_len_filter_spec (o : Option Std.U64) :
    core.option.Option.filter
      aead.chacha20poly1305.add_len.closure.Insts.CoreOpsFunctionFnOnceTupleShared0U64Bool o ()
    ⦃ o' => ∀ v, o' = some v → o = some v ∧ v.val ≤ vgPMax ⦄ := by
  cases o with
  | none => simp [core.option.Option.filter]
  | some x =>
    simp only [core.option.Option.filter,
      aead.chacha20poly1305.add_len.closure.Insts.CoreOpsFunctionFnOnceTupleShared0U64Bool.call_once]
    step*

@[step]
theorem add_len_spec (len : Std.U64) (n : Std.Usize) :
    aead.chacha20poly1305.add_len len n ⦃ r => ∀ v, r = .Ok v → len.val + n.val ≤ vgPMax ⦄ := by
  unfold aead.chacha20poly1305.add_len
  step*
  cases o1 with
  | none => simp
  | some v =>
    simp only [core.option.Option.ok_or_some]
    simp_all

@[step]
theorem check_len_spec (n : Std.Usize) :
    aead.chacha20poly1305.check_len n ⦃ r => r = .Ok () → n.val ≤ vgPMax ⦄ := by
  unfold aead.chacha20poly1305.check_len
  step*
  cases r <;> simp_all [core.result.Result.map,
    aead.chacha20poly1305.check_len.closure.Insts.CoreOpsFunctionFnOnceTupleU64Tuple.call_once]

/-- `ChaCha20Poly1305::decrypt` calls `vg_chacha20_poly1305_open_to` only
with `dst_len = len ≤ P_MAX`: under the dispatcher model, which fails
otherwise, it never fails, given that the pointer-producing primitives
(which Aeneas cannot model) return. -/
theorem decrypt_meets_open_to_pre
    (h_dit : ∃ d, verified_garbage_cpu.Dit.assume = ok d)
    (h_ptr : ∀ s : Slice Std.U8, ∃ p, core.slice.Slice.as_ptr s = ok p)
    (h_mut : ∀ s : Slice Std.U8, ∃ p, core.slice.Slice.as_mut_ptr s = ok (p, s))
    (self : aead.chacha20poly1305.ChaCha20Poly1305) (nonce : Array Std.U8 12#usize)
    (aad ciphertext : Slice Std.U8) (tag : Array Std.U8 16#usize) (out : Slice Std.U8) :
    aead.chacha20poly1305.ChaCha20Poly1305.decrypt self nonce aad ciphertext tag out
      ⦃ _ => True ⦄ := by
  obtain ⟨d, hd⟩ := h_dit
  obtain ⟨p2, hp2⟩ := h_ptr aad
  obtain ⟨p3, hp3⟩ := h_ptr ciphertext
  obtain ⟨p4, hp4⟩ := h_mut out
  unfold aead.chacha20poly1305.ChaCha20Poly1305.decrypt dit.Guard.new dit.Guard.token dit.Mode.on
  simp only [hd, hp2, hp3, hp4, core.ptr.from_ref]
  step*
  rename_i _ hcf hne
  have hr : r = .Ok () := by cases r <;> simp_all
  have hle := r_post hr
  simp only [bne_iff_ne, ne_eq, Decidable.not_not] at hne
  simp only [verified_garbage_asm_x86_64.dispatch.chacha20poly1305.vg_chacha20_poly1305_open_to_auto,
    openToPre, hne, hle, and_self, ite_true]
  by_cases h : openToResult = 1#u32 <;> simp [h]

end VgSpike
