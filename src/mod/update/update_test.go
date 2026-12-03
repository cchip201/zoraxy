package update

import "testing"

func TestGetVersionIntFromVersionNumber(t *testing.T) {
	testCases := []struct {
		name     string
		version  string
		expected int
	}{
		{"ShouldHandleRelease", "3.3.5", 335},
		{"ShouldHandleOlderRelease", "3.0.7", 307},
		// A downstream build carries a suffix after the version (3.3.5-cmc1). The config upgrade compares these ints, so a
		// suffix must not turn the version into 0, which would skip the upgrade routine of the release it is built from.
		{"ShouldIgnoreSuffix", "3.3.5-cmc1", 335},
		{"ShouldIgnoreSecondSuffix", "3.3.5-cmc2", 335},
		{"ShouldIgnoreThirdSuffix", "3.3.5-cmc3", 335},
		{"ShouldIgnoreFourthSuffix", "3.3.5-cmc4", 335},
		{"ShouldIgnoreFifthSuffix", "3.3.5-cmc5", 335},
		{"ShouldIgnoreBuildMetadata", "3.3.5+local", 335},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if have := GetVersionIntFromVersionNumber(tc.version); have != tc.expected {
				t.Errorf("GetVersionIntFromVersionNumber(%q) = %d, want %d", tc.version, have, tc.expected)
			}
		})
	}
}
