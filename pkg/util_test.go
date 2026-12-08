package pkg

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestGenerateNextKsn_DoesNotModifyInput: both generators used to write the new
// counter into the caller's KSN (AES via append on ksn[:8], which keeps ksn's
// capacity; DES by assigning into ksn), so a caller keeping the previous KSN
// for a retry or a log entry silently lost it.
func TestGenerateNextKsn_DoesNotModifyInput(t *testing.T) {
	for _, tc := range []struct {
		name string
		ksn  string
		next func([]byte) ([]byte, error)
		want string
	}{
		{"aes", "123456789012345600000001", GenerateNextAesKsn, "123456789012345600000002"},
		{"des", "ffff9876543210e00001", GenerateNextDesKsn, "ffff9876543210e00002"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ksn := HexDecode(tc.ksn)
			next, err := tc.next(ksn)
			require.NoError(t, err)
			require.Equal(t, tc.want, HexEncode(next))
			require.Equal(t, tc.ksn, HexEncode(ksn), "input KSN was modified")

			next[0] ^= 0xFF
			require.Equal(t, tc.ksn, HexEncode(ksn), "result shares the input's array")
		})
	}
}

// TestGenerateNextKsn_RejectsWrongLength: an AES KSN is exactly 12 bytes (with
// any other length the counter is read from the wrong bytes and an 8-byte
// input was accepted); a DES KSN shorter than its 3 counter bytes panicked.
func TestGenerateNextKsn_RejectsWrongLength(t *testing.T) {
	for _, n := range []int{0, 5, 8, 11, 13} {
		_, err := GenerateNextAesKsn(make([]byte, n))
		require.Error(t, err, "AES length %d", n)
	}
	for _, n := range []int{0, 2} {
		_, err := GenerateNextDesKsn(make([]byte, n))
		require.Error(t, err, "DES length %d", n)
	}
}

func TestGenerateNextAesKsn_RejectsExhaustedCounter(t *testing.T) {
	for _, ksn := range []string{"1234567890123456FFFF0000", "1234567890123456FFFF0001", "1234567890123456FFFFFFFF"} {
		next, err := GenerateNextAesKsn(HexDecode(ksn))
		require.Error(t, err, ksn)
		require.Nil(t, next, ksn)
	}
}

func TestGenerateNextAesKsn_LastValidCounter(t *testing.T) {
	next, err := GenerateNextAesKsn(HexDecode("1234567890123456FFFEFFFF"))
	require.NoError(t, err)
	require.Equal(t, "1234567890123456ffff0000", HexEncode(next))
	require.True(t, IsValidAesKsn(next))
}

func TestGetDesTcFromKsn_ThreeBytes(t *testing.T) {
	tests := []struct {
		ksn  string
		want uint32
	}{
		{ksn: "000000", want: 0},
		{ksn: "000001", want: 1},
		{ksn: "E00005", want: 5},
		{ksn: "1FFFFF", want: 0x1FFFFF},
	}
	for _, tc := range tests {
		require.Equal(t, tc.want, GetDesTcFromKsn(HexDecode(tc.ksn)), tc.ksn)
	}
	require.Equal(t, uint32(0), GetDesTcFromKsn(HexDecode("0001")))
}

func TestGenerateNextDesKsn_ThreeBytesAdvances(t *testing.T) {
	ksn := HexDecode("000001")
	for want := uint32(2); want <= 4; want++ {
		next, err := GenerateNextDesKsn(ksn)
		require.NoError(t, err)
		require.Equal(t, want, GetDesTcFromKsn(next))
		ksn = next
	}
}
