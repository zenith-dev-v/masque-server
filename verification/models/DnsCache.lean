import Std

namespace Masque

/-!
Unbounded algebraic specifications for the shared async DNS cache:
1. RFC 1035 / RFC 2181 §8 / RFC 2308 §2.2 & §5 / RFC 8484 §5.1 TTL normalization,
   DoH HTTP Age subtraction, SOA-gated negative caching, and ceiling clamping.
2. Unbounded LRU table well-formedness, expiry, zero-TTL invalidation, and tail eviction.
3. Fail-closed dual-stack cache fast-path gating.
-/

def maxValidDnsTtl : Nat := 2147483647

def normalizeDnsTtl (raw : Nat) : Nat :=
  if raw > maxValidDnsTtl then 0 else raw

inductive HttpAge where
  | seconds (n : Nat)
  | invalid
deriving DecidableEq

def applyHttpAge (wireTtl : Option Nat) (age : HttpAge) : Option Nat :=
  match wireTtl, age with
  | some t, .seconds a => some (normalizeDnsTtl t - a)
  | _, _ => none

def effPosTtl (wireTtl : Option Nat) (maxTtl : Nat) : Option Nat :=
  if maxTtl = 0 then
    none
  else
    match wireTtl with
    | none => none
    | some t =>
      let norm := normalizeDnsTtl t
      if norm = 0 then none else some (min norm maxTtl)

def effNegTtl (wireTtl : Option Nat) (maxNegTtl : Nat) : Option Nat :=
  if maxNegTtl = 0 then
    none
  else
    match wireTtl with
    | none => none
    | some t =>
      let norm := normalizeDnsTtl t
      if norm = 0 then none else some (min norm maxNegTtl)

def foldRfc2308NegTtl (cnameTtl : Option Nat) (soa : Option (Nat × Nat)) : Option Nat :=
  match soa with
  | none => none
  | some (soaRrTtl, soaMin) =>
    let soaEff := min (normalizeDnsTtl soaRrTtl) (normalizeDnsTtl soaMin)
    match cnameTtl with
    | none => some soaEff
    | some c => some (min (normalizeDnsTtl c) soaEff)

/-- Normalized DNS label list ordered from leftmost label to root (`[]` = `.`). -/
abbrev DnsName := List Nat

def isZoneAncestor (zone target : DnsName) : Bool :=
  decide (zone <:+ target)

def foldRfc2308ZoneNegTtl (target : DnsName) (cnameTtl : Option Nat) (soaZone : DnsName)
    (soa : Option (Nat × Nat)) : Option Nat :=
  if isZoneAncestor soaZone target then
    foldRfc2308NegTtl cnameTtl soa
  else
    none

theorem zone_ancestor_root_and_self (target : DnsName) :
    isZoneAncestor [] target = true ∧ isZoneAncestor target target = true := by
  simp [isZoneAncestor, List.nil_suffix]

theorem zone_ancestor_parent (prefixLabels zone : DnsName) :
    isZoneAncestor zone (prefixLabels ++ zone) = true := by
  simp [isZoneAncestor, List.suffix_append]

theorem zone_ancestor_rejects_unrelated_head (zLabel tLabel : Nat) (zoneRest : DnsName)
    (hne : zLabel ≠ tLabel) :
    isZoneAncestor (zLabel :: zoneRest) (tLabel :: zoneRest) = false := by
  simp only [isZoneAncestor, decide_eq_false_iff_not]
  intro hsuf
  rcases hsuf with ⟨pre, hpre⟩
  cases pre with
  | nil =>
    simp at hpre
    exact hne hpre
  | cons hd tl =>
    have hlen := congrArg List.length hpre
    simp at hlen
    omega

theorem rfc2308_unrelated_soa_never_caches (target : DnsName) (cnameTtl : Option Nat)
    (soaZone : DnsName) (soa : Option (Nat × Nat)) (h : isZoneAncestor soaZone target = false) :
    foldRfc2308ZoneNegTtl target cnameTtl soaZone soa = none := by
  simp [foldRfc2308ZoneNegTtl, h]

theorem rfc2308_valid_zone_soa_bounded (target : DnsName) (cnameTtl : Option Nat)
    (soaZone : DnsName) (soaRrTtl soaMin eff : Nat)
    (h : foldRfc2308ZoneNegTtl target cnameTtl soaZone (some (soaRrTtl, soaMin)) = some eff) :
    isZoneAncestor soaZone target = true ∧
    eff ≤ normalizeDnsTtl soaRrTtl ∧
    eff ≤ normalizeDnsTtl soaMin := by
  unfold foldRfc2308ZoneNegTtl at h
  by_cases hz : isZoneAncestor soaZone target = true
  · simp [hz, foldRfc2308NegTtl] at h
    cases cnameTtl with
    | none =>
      simp at h
      subst h
      exact ⟨hz, by omega, by omega⟩
    | some c =>
      simp at h
      subst h
      exact ⟨hz, by omega, by omega⟩
  · simp [hz] at h

theorem normalize_dns_ttl_high_bit_zeroes (raw : Nat) :
    (raw > maxValidDnsTtl → normalizeDnsTtl raw = 0) ∧
    (raw ≤ maxValidDnsTtl → normalizeDnsTtl raw = raw) ∧
    normalizeDnsTtl raw ≤ raw ∧
    normalizeDnsTtl raw ≤ maxValidDnsTtl := by
  unfold normalizeDnsTtl maxValidDnsTtl
  by_cases h : raw > 2147483647 <;> simp [h] <;> omega

theorem positive_ttl_zero_or_missing_bypasses (maxTtl : Nat) :
    effPosTtl none maxTtl = none ∧
    effPosTtl (some 0) maxTtl = none ∧
    effPosTtl (some 1) 0 = none := by
  simp [effPosTtl, normalizeDnsTtl, maxValidDnsTtl]

theorem positive_ttl_bounded (t maxTtl eff : Nat)
    (h : effPosTtl (some t) maxTtl = some eff) :
    1 ≤ eff ∧ eff ≤ normalizeDnsTtl t ∧ eff ≤ t ∧ eff ≤ maxTtl := by
  unfold effPosTtl at h
  by_cases hm : maxTtl = 0
  · simp [hm] at h
  · by_cases hz : normalizeDnsTtl t = 0
    · simp [hm, hz] at h
    · simp [hm, hz] at h
      subst h
      have hn : normalizeDnsTtl t ≤ t := by
        unfold normalizeDnsTtl
        split <;> omega
      omega

theorem negative_ttl_missing_soa_zero_or_disabled_bypasses (maxNegTtl : Nat) (wireTtl : Option Nat) :
    effNegTtl none maxNegTtl = none ∧
    effNegTtl (some 0) maxNegTtl = none ∧
    effNegTtl wireTtl 0 = none := by
  simp [effNegTtl, normalizeDnsTtl, maxValidDnsTtl]

theorem negative_ttl_bounded (t maxNegTtl eff : Nat)
    (h : effNegTtl (some t) maxNegTtl = some eff) :
    1 ≤ eff ∧ eff ≤ normalizeDnsTtl t ∧ eff ≤ t ∧ eff ≤ maxNegTtl := by
  unfold effNegTtl at h
  by_cases hm : maxNegTtl = 0
  · simp [hm] at h
  · by_cases hz : normalizeDnsTtl t = 0
    · simp [hm, hz] at h
    · simp [hm, hz] at h
      subst h
      have hn : normalizeDnsTtl t ≤ t := by
        unfold normalizeDnsTtl
        split <;> omega
      omega

theorem rfc2308_negative_ttl_le_all (cnameTtl soaRrTtl soaMin eff : Nat)
    (h : foldRfc2308NegTtl (some cnameTtl) (some (soaRrTtl, soaMin)) = some eff) :
    eff ≤ normalizeDnsTtl cnameTtl ∧
    eff ≤ normalizeDnsTtl soaRrTtl ∧
    eff ≤ normalizeDnsTtl soaMin := by
  unfold foldRfc2308NegTtl at h
  simp at h
  subst h
  omega

theorem rfc2308_missing_soa_never_produces_ttl (cnameTtl : Option Nat) :
    foldRfc2308NegTtl cnameTtl none = none := by
  rfl

theorem rfc2308_high_bit_rr_zeroes_negative_ttl (cnameTtl : Option Nat) (soaRrTtl soaMin : Nat) :
    (soaRrTtl > maxValidDnsTtl ∨ soaMin > maxValidDnsTtl) →
    foldRfc2308NegTtl cnameTtl (some (soaRrTtl, soaMin)) = some 0 := by
  intro h
  unfold foldRfc2308NegTtl normalizeDnsTtl
  cases h with
  | inl hrr =>
    cases cnameTtl <;> simp [hrr]
  | inr hmin =>
    cases cnameTtl <;> simp [hmin]

theorem doh_age_invalid_or_expired_bypasses (wireTtl : Option Nat) (t age maxTtl : Nat) :
    effPosTtl (applyHttpAge wireTtl .invalid) maxTtl = none ∧
    effNegTtl (applyHttpAge wireTtl .invalid) maxTtl = none ∧
    (normalizeDnsTtl t ≤ age →
      effPosTtl (applyHttpAge (some t) (.seconds age)) maxTtl = none ∧
      effNegTtl (applyHttpAge (some t) (.seconds age)) maxTtl = none) := by
  refine ⟨?_, ?_, ?_⟩
  · cases wireTtl <;> simp [applyHttpAge, effPosTtl]
  · cases wireTtl <;> simp [applyHttpAge, effNegTtl]
  · intro hexp
    have hsub : normalizeDnsTtl t - age = 0 := by omega
    simp only [applyHttpAge, hsub]
    simp [effPosTtl, effNegTtl, normalizeDnsTtl, maxValidDnsTtl]

theorem doh_age_subtracted_before_cap (t age maxTtl : Nat)
    (hmax : 0 < maxTtl) (hlive : age < normalizeDnsTtl t) :
    effPosTtl (applyHttpAge (some t) (.seconds age)) maxTtl = some (min (normalizeDnsTtl t - age) maxTtl) ∧
    effNegTtl (applyHttpAge (some t) (.seconds age)) maxTtl = some (min (normalizeDnsTtl t - age) maxTtl) := by
  have hbound : normalizeDnsTtl t - age ≤ maxValidDnsTtl := by
    have hn : normalizeDnsTtl t ≤ maxValidDnsTtl := by
      unfold normalizeDnsTtl
      split <;> omega
    omega
  have hnorm : normalizeDnsTtl (normalizeDnsTtl t - age) = normalizeDnsTtl t - age :=
    (normalize_dns_ttl_high_bit_zeroes (normalizeDnsTtl t - age)).2.1 hbound
  have hne : normalizeDnsTtl t - age ≠ 0 := by omega
  have hmaxne : maxTtl ≠ 0 := by omega
  unfold applyHttpAge effPosTtl effNegTtl
  simp [hmaxne, hnorm, hne]

theorem doh_age_subtracted_before_cap_example :
    effPosTtl (applyHttpAge (some 600) (.seconds 250)) 300 = some 300 ∧
    effPosTtl (applyHttpAge (some 60) (.seconds 60)) 300 = none ∧
    effNegTtl (applyHttpAge (some 600) (.seconds 250)) 300 = some 300 ∧
    effNegTtl (applyHttpAge (some 60) (.seconds 60)) 300 = none := by
  decide

/-- MRU-at-head association list model of `LruTable` over arbitrary keys and capacity. -/
structure LruEntry where
  key : Nat
  val : Nat
  expiresAt : Nat
deriving DecidableEq

abbrev LruModel := List LruEntry

def LruWellFormed (cap : Nat) (es : LruModel) : Prop :=
  es.length ≤ cap ∧ (es.map (·.key)).Nodup

def lruRemove (k : Nat) (es : LruModel) : LruModel :=
  es.filter (fun e => !(e.key == k))

def lruFind (k : Nat) (es : LruModel) : Option LruEntry :=
  es.find? (fun e => e.key == k)

def lruGet (k : Nat) (now : Nat) (es : LruModel) : Option Nat × LruModel :=
  match lruFind k es with
  | none => (none, es)
  | some e =>
    if now ≥ e.expiresAt then
      (none, lruRemove k es)
    else
      (some e.val, e :: lruRemove k es)

def lruInsert (cap : Nat) (k val expiresAt now : Nat) (es : LruModel) : LruModel :=
  if cap = 0 ∨ expiresAt ≤ now then
    lruRemove k es
  else
    let without := lruRemove k es
    let trimmed := if without.length = cap then without.dropLast else without
    ⟨k, val, expiresAt⟩ :: trimmed

inductive CacheOp where
  | insert (key val expiresAt now : Nat)
  | get (key now : Nat)
  | remove (key : Nat)

def applyOp (cap : Nat) (es : LruModel) : CacheOp → LruModel
  | .insert k v exp now => lruInsert cap k v exp now es
  | .get k now => (lruGet k now es).2
  | .remove k => lruRemove k es

def runTrace (cap : Nat) (es : LruModel) : List CacheOp → LruModel
  | [] => es
  | op :: ops => runTrace cap (applyOp cap es op) ops

private theorem nodup_filter_map_key (es : LruModel) (k : Nat)
    (h : (es.map (·.key)).Nodup) :
    ((lruRemove k es).map (·.key)).Nodup :=
  h.sublist (List.Sublist.map LruEntry.key List.filter_sublist)

private theorem key_not_mem_remove (es : LruModel) (k : Nat) :
    k ∉ (lruRemove k es).map (·.key) := by
  unfold lruRemove
  intro hmem
  rw [List.mem_map] at hmem
  rcases hmem with ⟨e, he, hkey⟩
  have hne : e.key ≠ k := by
    have hb := (List.mem_filter.mp he).2
    simpa using hb
  exact hne hkey

private theorem remove_length_le (es : LruModel) (k : Nat) :
    (lruRemove k es).length ≤ es.length := by
  unfold lruRemove
  exact List.length_filter_le _ _

private theorem remove_length_lt_of_find (es : LruModel) (k : Nat) (e : LruEntry)
    (h : lruFind k es = some e) :
    (lruRemove k es).length < es.length := by
  unfold lruFind at h
  unfold lruRemove
  induction es with
  | nil => simp at h
  | cons hd tl ih =>
    simp only [List.find?_cons] at h
    by_cases hk : hd.key = k
    · simp only [List.filter_cons, hk, beq_self_eq_true, Bool.not_true, Bool.false_eq_true,
        ite_false, List.length_cons]
      have hle := List.length_filter_le (fun x : LruEntry => !(x.key == k)) tl
      omega
    · have hb : (hd.key == k) = false := beq_false_of_ne hk
      simp only [hb] at h
      have hlt := ih h
      simp only [List.filter_cons, hb, Bool.not_false, ite_true, List.length_cons]
      omega

private theorem map_key_dropLast_nodup (es : LruModel)
    (h : (es.map (·.key)).Nodup) :
    (es.dropLast.map (·.key)).Nodup :=
  h.sublist (List.Sublist.map LruEntry.key (List.dropLast_sublist es))

private theorem not_mem_dropLast_map_key (es : LruModel) (k : Nat)
    (h : k ∉ es.map (·.key)) :
    k ∉ es.dropLast.map (·.key) := fun hmem =>
  h ((List.Sublist.map LruEntry.key (List.dropLast_sublist es)).subset hmem)

theorem lru_remove_preserves_wf (cap k : Nat) (es : LruModel)
    (h : LruWellFormed cap es) :
    LruWellFormed cap (lruRemove k es) :=
  ⟨Nat.le_trans (remove_length_le es k) h.1, nodup_filter_map_key es k h.2⟩

theorem lru_get_preserves_wf (cap k now : Nat) (es : LruModel)
    (h : LruWellFormed cap es) :
    LruWellFormed cap (lruGet k now es).2 := by
  unfold lruGet
  cases hf : lruFind k es with
  | none => exact h
  | some e =>
    by_cases hexp : now ≥ e.expiresAt
    · simp [hexp]
      exact lru_remove_preserves_wf cap k es h
    · simp [hexp]
      have hek : e.key = k := by
        have := List.find?_some hf
        simpa using this
      have hlt := remove_length_lt_of_find es k e hf
      have hle : (lruRemove k es).length + 1 ≤ cap := by
        have := h.1
        omega
      refine ⟨by simpa [List.length_cons] using hle, ?_⟩
      simp only [List.map_cons, List.nodup_cons, hek]
      exact ⟨key_not_mem_remove es k, nodup_filter_map_key es k h.2⟩

theorem lru_insert_preserves_wf (cap k val expiresAt now : Nat) (es : LruModel)
    (h : LruWellFormed cap es) :
    LruWellFormed cap (lruInsert cap k val expiresAt now es) := by
  unfold lruInsert
  by_cases hdrop : cap = 0 ∨ expiresAt ≤ now
  · simp [hdrop]
    exact lru_remove_preserves_wf cap k es h
  · simp [hdrop]
    have hrem_wf := lru_remove_preserves_wf cap k es h
    have hnot : k ∉ (lruRemove k es).map (·.key) := key_not_mem_remove es k
    by_cases hfull : (lruRemove k es).length = cap
    · simp only [hfull, ite_true]
      refine ⟨?_, ?_⟩
      · have hlen : (lruRemove k es).dropLast.length = (lruRemove k es).length - 1 :=
          List.length_dropLast
        simp only [List.length_cons]
        omega
      · simp only [List.map_cons, List.nodup_cons]
        exact ⟨not_mem_dropLast_map_key _ k hnot, map_key_dropLast_nodup _ hrem_wf.2⟩
    · simp only [hfull, ite_false]
      refine ⟨?_, ?_⟩
      · have := hrem_wf.1
        simp only [List.length_cons]
        omega
      · simp only [List.map_cons, List.nodup_cons]
        exact ⟨hnot, hrem_wf.2⟩

theorem lru_trace_preserves_wf (cap : Nat) (es : LruModel) (ops : List CacheOp)
    (h : LruWellFormed cap es) :
    LruWellFormed cap (runTrace cap es ops) := by
  induction ops generalizing es with
  | nil => exact h
  | cons op rest ih =>
    apply ih
    cases op with
    | insert k v exp now => exact lru_insert_preserves_wf cap k v exp now es h
    | get k now => exact lru_get_preserves_wf cap k now es h
    | remove k => exact lru_remove_preserves_wf cap k es h

theorem lru_get_never_returns_expired (k now : Nat) (es : LruModel) (e : LruEntry)
    (hfind : lruFind k es = some e) (hexp : now ≥ e.expiresAt) :
    lruGet k now es = (none, lruRemove k es) := by
  simp [lruGet, hfind, hexp]

theorem lru_insert_zero_ttl_invalidates (cap k val now : Nat) (es : LruModel) :
    lruInsert cap k val now now es = lruRemove k es ∧
    (lruGet k now (lruInsert cap k val now now es)).1 = none := by
  have hins : lruInsert cap k val now now es = lruRemove k es := by
    simp [lruInsert]
  refine ⟨hins, ?_⟩
  rw [hins]
  unfold lruGet
  suffices lruFind k (lruRemove k es) = none by simp [this]
  unfold lruFind lruRemove
  induction es with
  | nil => simp
  | cons hd tl _ih =>
    by_cases hk : hd.key = k
    · simp [hk]
    · have hb : (hd.key == k) = false := beq_false_of_ne hk
      simp [hb]

theorem lru_insert_valid_visible_immediately (cap k val expiresAt now : Nat) (es : LruModel)
    (hcap : 0 < cap) (hlive : now < expiresAt) :
    (lruGet k now (lruInsert cap k val expiresAt now es)).1 = some val := by
  have hcap_ne : cap ≠ 0 := by omega
  have hnotle : ¬ (expiresAt ≤ now) := by omega
  simp [lruInsert, hcap_ne, hnotle, lruGet, lruFind]

theorem lru_insert_full_evicts_tail (cap k val expiresAt now : Nat) (es : LruModel)
    (hcap : 0 < cap) (hlive : now < expiresAt) (hmiss : lruFind k es = none)
    (hfull : es.length = cap) :
    lruInsert cap k val expiresAt now es = ⟨k, val, expiresAt⟩ :: es.dropLast := by
  have hcap_ne : cap ≠ 0 := by omega
  have hnotle : ¬ (expiresAt ≤ now) := by omega
  have hkeep : lruRemove k es = es := by
    unfold lruRemove
    rw [List.filter_eq_self]
    intro a ha
    have hneq : (a.key == k) = false := by
      have h := List.find?_eq_none.mp hmiss a ha
      cases hb : (a.key == k) with
      | false => rfl
      | true => exact False.elim (h hb)
    simp [hneq]
  simp [lruInsert, hcap_ne, hnotle, hkeep, hfull]

inductive FamilyOrder where
  | ipv6First
  | ipv4First
  | ipv4Only
  | ipv6Only
deriving DecidableEq

inductive FamState where
  | miss
  | negative
  | positive
deriving DecidableEq

inductive CacheDecision where
  | cacheMiss
  | empty
  | v4Only
  | v6Only
  | v4ThenV6
  | v6ThenV4
deriving DecidableEq

def resolveCachedDualStack : FamilyOrder → FamState → FamState → CacheDecision
  | .ipv4Only, .miss, _ => .cacheMiss
  | .ipv4Only, .negative, _ => .empty
  | .ipv4Only, .positive, _ => .v4Only
  | .ipv6Only, _, .miss => .cacheMiss
  | .ipv6Only, _, .negative => .empty
  | .ipv6Only, _, .positive => .v6Only
  | .ipv4First, .miss, _ => .cacheMiss
  | .ipv4First, _, .miss => .cacheMiss
  | .ipv4First, .negative, .negative => .empty
  | .ipv4First, .positive, .negative => .v4Only
  | .ipv4First, .negative, .positive => .v6Only
  | .ipv4First, .positive, .positive => .v4ThenV6
  | .ipv6First, .miss, _ => .cacheMiss
  | .ipv6First, _, .miss => .cacheMiss
  | .ipv6First, .negative, .negative => .empty
  | .ipv6First, .negative, .positive => .v6Only
  | .ipv6First, .positive, .negative => .v4Only
  | .ipv6First, .positive, .positive => .v6ThenV4

theorem dual_stack_fast_path_never_bypasses_missing_sibling (order : FamilyOrder) (v4 v6 : FamState) :
    ((order = .ipv4First ∨ order = .ipv6First) ∧ (v4 = .miss ∨ v6 = .miss)) →
    resolveCachedDualStack order v4 v6 = .cacheMiss := by
  cases order <;> cases v4 <;> cases v6 <;> simp [resolveCachedDualStack]

def candidatesFastPath (decisions : List CacheDecision) : Bool :=
  decisions.all (fun d => d ≠ .cacheMiss)

theorem candidates_fast_path_requires_no_prior_miss (ds : List CacheDecision) :
    candidatesFastPath ds = true ↔ .cacheMiss ∉ ds := by
  unfold candidatesFastPath
  rw [List.all_eq_true]
  constructor
  · intro hall hmem
    have := hall .cacheMiss hmem
    simp at this
  · intro hnot d hd
    have hne : d ≠ .cacheMiss := fun heq => hnot (heq ▸ hd)
    simp [hne]

#print axioms normalize_dns_ttl_high_bit_zeroes
#print axioms positive_ttl_zero_or_missing_bypasses
#print axioms positive_ttl_bounded
#print axioms negative_ttl_missing_soa_zero_or_disabled_bypasses
#print axioms negative_ttl_bounded
#print axioms rfc2308_negative_ttl_le_all
#print axioms rfc2308_missing_soa_never_produces_ttl
#print axioms rfc2308_high_bit_rr_zeroes_negative_ttl
#print axioms zone_ancestor_root_and_self
#print axioms zone_ancestor_parent
#print axioms zone_ancestor_rejects_unrelated_head
#print axioms rfc2308_unrelated_soa_never_caches
#print axioms rfc2308_valid_zone_soa_bounded
#print axioms doh_age_invalid_or_expired_bypasses
#print axioms doh_age_subtracted_before_cap
#print axioms doh_age_subtracted_before_cap_example
#print axioms lru_remove_preserves_wf
#print axioms lru_get_preserves_wf
#print axioms lru_insert_preserves_wf
#print axioms lru_trace_preserves_wf
#print axioms lru_get_never_returns_expired
#print axioms lru_insert_zero_ttl_invalidates
#print axioms lru_insert_valid_visible_immediately
#print axioms lru_insert_full_evicts_tail
#print axioms dual_stack_fast_path_never_bypasses_missing_sibling
#print axioms candidates_fast_path_requires_no_prior_miss

end Masque
