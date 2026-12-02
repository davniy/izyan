package rootedproof

import "fmt"

// Two-pass census size policy. These are transport/proof limits, not private
// worker input limits. Soft exceedance is a warning; hard exceedance refuses
// admission.
const (
	RootedCensusSoftBytes            int64 = 256 << 10
	RootedCensusHardBytes            int64 = 1 << 20
	RootedCensusStatementSoftBytes   int64 = 120 << 10
	RootedCensusStatementHardBytes   int64 = 960 << 10
	RootedCensusCertificateSoftBytes int64 = 128 << 10
	RootedCensusCertificateHardBytes int64 = 1 << 20
)

// LimitClass names one independently notified/refused class.
type LimitClass string

const (
	LimitClassAcquisition LimitClass = "acquisition"
	LimitClassStatement   LimitClass = "fact_statement"
	LimitClassCertificate LimitClass = "certificate"
)

// LimitNotice is a source-free warning recomputed from verified bytes. It is
// never a trusted serialized flag.
type LimitNotice struct {
	Class   LimitClass `json:"class"`
	Bytes   int64      `json:"bytes"`
	Soft    int64      `json:"soft"`
	Hard    int64      `json:"hard"`
	Message string     `json:"message"`
}

// CheckCensusLimits applies the two-pass soft/hard policy. remaining is the
// finding/caller reservation left before this pass; a negative value means no
// reservation was supplied. Exact fits pass. Soft+1 warns, hard+1 refuses.
func CheckCensusLimits(statementBytes, certificateBytes, remaining int64) ([]LimitNotice, error) {
	if remaining >= 0 && certificateBytes > remaining {
		return nil, fmt.Errorf("census certificate requires %d bytes, exceeding the remaining %d-byte reservation", certificateBytes, remaining)
	}
	var notices []LimitNotice
	appendNotice := func(class LimitClass, bytes, soft, hard int64) error {
		if bytes > hard {
			return fmt.Errorf("%s requires %d bytes, exceeding the hard ceiling %d", class, bytes, hard)
		}
		if bytes > soft {
			notices = append(notices, LimitNotice{
				Class: class, Bytes: bytes, Soft: soft, Hard: hard,
				Message: fmt.Sprintf("%s is above the %d-byte soft threshold; hard ceiling is %d", class, soft, hard),
			})
		}
		return nil
	}
	if err := appendNotice(LimitClassStatement, statementBytes, RootedCensusStatementSoftBytes, RootedCensusStatementHardBytes); err != nil {
		return nil, err
	}
	if err := appendNotice(LimitClassCertificate, certificateBytes, RootedCensusCertificateSoftBytes, RootedCensusCertificateHardBytes); err != nil {
		return nil, err
	}
	// The certificate envelope includes the fact statement. Pass-one bytes are
	// accounted separately by the caller's remaining reservation, so counting
	// the statement again here would double-charge it.
	total := certificateBytes
	if total > RootedCensusHardBytes {
		return nil, fmt.Errorf("two-pass acquisition requires %d accepted bytes, exceeding the hard ceiling %d", total, RootedCensusHardBytes)
	}
	if total > RootedCensusSoftBytes {
		notices = append(notices, LimitNotice{
			Class: LimitClassAcquisition, Bytes: total, Soft: RootedCensusSoftBytes, Hard: RootedCensusHardBytes,
			Message: fmt.Sprintf("two-pass acquisition is above the %d-byte soft threshold; hard ceiling is %d", RootedCensusSoftBytes, RootedCensusHardBytes),
		})
	}
	return notices, nil
}
