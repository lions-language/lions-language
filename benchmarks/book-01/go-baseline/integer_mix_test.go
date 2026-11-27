// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package gobaseline

import "testing"

var integerMixSink uint64

func integerMix(value uint64) uint64 {
	value ^= value >> 30
	value *= 0xbf58476d1ce4e5b9
	value ^= value >> 27
	value *= 0x94d049bb133111eb
	value ^= value >> 31
	return value
}

func runIntegerMix(seed uint64, rounds int) uint64 {
	value := seed
	for index := 0; index < rounds; index++ {
		value = integerMix(value + uint64(index)*0x9e3779b97f4a7c15)
	}
	return value
}

func TestIntegerMixOracle(t *testing.T) {
	const expected uint64 = 0xb11a86c3d592ce52
	if actual := runIntegerMix(0x6a09e667f3bcc909, 10_000); actual != expected {
		t.Fatalf("integer-mix oracle mismatch: got %#x, want %#x", actual, expected)
	}
}

func BenchmarkIntegerMix(b *testing.B) {
	b.ReportAllocs()
	b.SetBytes(32 * 8)
	b.ReportMetric(32, "mixes/op")
	value := uint64(0x6a09e667f3bcc909)
	for index := 0; index < b.N; index++ {
		value ^= runIntegerMix(value+uint64(index), 32)
	}
	integerMixSink = value
}
