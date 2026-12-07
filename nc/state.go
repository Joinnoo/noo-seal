package nc

// MembershipState is who is in a circle, according to its verified log (noo-core's MembershipState). The log
// (membership.go) fills it; the envelopes read it to find a signer.
type MembershipState struct {
	// The account that created the circle.
	Owner string
	// Current member devices.
	Devices map[Fingerprint]Membership
	// Every device ever added, kept so posts signed before a removal still verify.
	EverAdded map[Fingerprint]Membership
	// Every device an unbroken chain of real checks leads to.
	Checked map[Fingerprint]bool
	// Who a person is here when nobody checked them.
	FirstPhones map[Fingerprint]bool
	// Phones another person brought in for this account.
	LetIn map[Fingerprint]bool
	// Current devices per account.
	Phones map[string]int
	// Devices whose person deleted their account.
	Erased        map[Fingerprint]bool
	ErasedCurrent map[Fingerprint]bool
	// Who runs the circle (protocol 8).
	Admins map[string]bool
	// When each account got its first phone in (log seq).
	Since map[string]uint64
}

// Membership is a device the circle's log vouches for.
type Membership struct {
	Account    string
	Card       *DeviceCard
	Method     VerificationMethod
	ApprovedBy Fingerprint
}

func NewMembershipState() *MembershipState {
	return &MembershipState{
		Devices: map[Fingerprint]Membership{}, EverAdded: map[Fingerprint]Membership{}, Checked: map[Fingerprint]bool{},
		FirstPhones: map[Fingerprint]bool{}, LetIn: map[Fingerprint]bool{}, Phones: map[string]int{},
		Erased: map[Fingerprint]bool{}, ErasedCurrent: map[Fingerprint]bool{}, Admins: map[string]bool{}, Since: map[string]uint64{},
	}
}

// TrustedSenders is the keys a wrapped circle key may come from: current member devices only.
func (s *MembershipState) TrustedSenders() map[DevicePublicKey]bool {
	m := map[DevicePublicKey]bool{}
	for _, d := range s.Devices {
		m[d.Card.AgreementKey] = true
	}
	return m
}

// EverSenders is TrustedSenders with the phones taken out since.
func (s *MembershipState) EverSenders() map[DevicePublicKey]bool {
	m := map[DevicePublicKey]bool{}
	for _, d := range s.EverAdded {
		m[d.Card.AgreementKey] = true
	}
	return m
}

func (s *MembershipState) IsMember(card *DeviceCard) bool {
	d, ok := s.Devices[card.Fingerprint()]
	return ok && d.Card.Equal(card)
}

func (s *MembershipState) HasSeen(fp Fingerprint) bool {
	_, ok := s.EverAdded[fp]
	return ok || s.Erased[fp]
}

func (s *MembershipState) IsAdmin(account string) bool {
	return s.Admins[account] && s.Phones[account] > 0
}

func (s *MembershipState) Accounts() map[string]bool {
	m := map[string]bool{}
	for _, d := range s.Devices {
		m[d.Account] = true
	}
	return m
}

// VerificationMethod is how a device came into a circle's log.
type VerificationMethod int

const (
	MethodCreator       VerificationMethod = 0
	MethodInPerson      VerificationMethod = 1
	MethodInviteLink    VerificationMethod = 2
	MethodOwnDevice     VerificationMethod = 3
	MethodInviteChecked VerificationMethod = 4
	MethodSharedCircle  VerificationMethod = 5 // a direct circle (protocol 3): a card from a shared circle's log
)

func VerificationMethodOf(raw int) (VerificationMethod, bool) {
	if raw < 0 || raw > 5 {
		return 0, false
	}
	return VerificationMethod(raw), true
}
