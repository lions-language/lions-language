// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package coveragematrix

type V2Pair struct {
	Left  int
	Right int
}

type V2Dynamic interface{}

type V2PointerNode struct {
	Token int
}

func V2MapStringMixed(n int) int {
	values := make(map[string]int)
	for i := 0; i < n; i++ {
		values["alpha"] = values["alpha"] + i + 1
		values["beta"] = values["beta"] + i + 2
		values["gamma"] = values["gamma"] + i + 3
		if i%3 == 2 {
			delete(values, "beta")
		}
	}
	checksum := 0
	for _, value := range values {
		checksum += value
	}
	return checksum*10 + len(values)
}

func V2MapPairMixed(n int) int {
	values := make(map[V2Pair]int)
	for i := 0; i < n; i++ {
		key := V2Pair{Left: i, Right: i*2 + 1}
		values[key] = i*3 + 7
	}
	for i := 0; i < n; i++ {
		key := V2Pair{Left: i, Right: i*2 + 1}
		values[key] = values[key]*2 + 1
	}
	for i := 0; i < n; i += 2 {
		delete(values, V2Pair{Left: i, Right: i*2 + 1})
	}
	checksum := 0
	for key, value := range values {
		checksum += key.Left*3 + key.Right*5 + value
	}
	return checksum*10 + len(values)
}

func V2MapInterfaceMixed(n int) int {
	values := make(map[V2Dynamic]int)
	for i := 0; i < n; i++ {
		var key V2Dynamic
		key = i
		values[key] = i*5 + 11
	}
	for i := 0; i < n; i++ {
		var key V2Dynamic
		key = i
		values[key] = values[key] + i + 3
	}
	for i := 0; i < n; i += 2 {
		var key V2Dynamic
		key = i
		delete(values, key)
	}
	checksum := 0
	for _, value := range values {
		checksum += value
	}
	return checksum*10 + len(values)
}

func V2MapPointerLocal(n int) int {
	values := make(map[int]*V2PointerNode)
	for i := 0; i < n; i++ {
		node := new(V2PointerNode)
		node.Token = i*7 + 13
		values[i] = node
	}
	for i := 0; i < n; i += 2 {
		delete(values, i)
	}
	checksum := 0
	for _, node := range values {
		checksum += node.Token
	}
	return checksum*10 + len(values)
}
