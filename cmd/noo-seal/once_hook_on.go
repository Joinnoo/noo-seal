//go:build testkeychain

package main

import "os"

// D29, test builds only (-tags testkeychain): with NOO_SEAL_TEST_LOSE_ANSWER set, `private send` fails as at 11:17Z
// once the core says it went (the answer lost, « server answered 409 »), so the local stack can check the retry.
func onceLoseAnswer() bool { return os.Getenv("NOO_SEAL_TEST_LOSE_ANSWER") != "" }
