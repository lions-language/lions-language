// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package corecapsules

// Node is deliberately pointer-bearing so the GC capsule exercises descriptor
// emission, typed stores, transitive marking, and root updates.
type Node struct {
	Next  *Node
	Value int
}

// DenseNode keeps four pointer words live per scalar word. The GC capsule uses
// it separately from Node so pointer density is an explicit frozen input rather
// than an inference from aggregate allocation counters.
type DenseNode struct {
	Next  *DenseNode
	Left  *DenseNode
	Right *DenseNode
	Back  *DenseNode
	Value int
}

type Pair struct {
	Left  int
	Right int
}

type Dynamic interface{}

func SliceWork(n int) int {
	values := make([]int, 0, n)
	for i := 0; i < n; i++ {
		values = append(values, i*3+1)
	}
	copy(values[1:], values)
	checksum := 0
	for i, value := range values {
		checksum += (i + 1) * value
	}
	return checksum*1000 + len(values)*10 + cap(values)
}

func MapWork(n int) int {
	values := make(map[int]int)
	pairs := make(map[Pair]int)
	interfaces := make(map[Dynamic]int)
	for i := 0; i < n; i++ {
		values[i] = i*5 + 7
		pair := Pair{Left: i, Right: i*2 + 1}
		pairs[pair] = i*7 + 3
		var dynamic Dynamic
		dynamic = i
		interfaces[dynamic] = i*11 + 5
	}
	delete(values, n/3)
	count := 0
	checksum := 0
	for key, value := range values {
		count++
		checksum += key*17 + value*3
	}
	for i := 0; i < n; i++ {
		pair := Pair{Left: i, Right: i*2 + 1}
		var dynamic Dynamic
		dynamic = i
		// Keep each indexed lookup as an explicit checked-HIR statement.  This
		// still exercises aggregate/interface hashing while avoiding an
		// unrelated expression-normalization limitation in the capsule source.
		pairValue := pairs[pair]
		dynamicValue := interfaces[dynamic]
		checksum += pairValue*5 + dynamicValue*7
	}
	return checksum*1000 + count*10 + len(values)
}

func BuildGraph(n int) *Node {
	var head *Node
	for i := 0; i < n; i++ {
		node := new(Node)
		node.Next = head
		node.Value = i + 1
		head = node
	}
	return head
}

func GraphChecksum(head *Node) int {
	checksum := 0
	for head != nil {
		checksum = (checksum*17 + head.Value) % 1000000007
		head = head.Next
	}
	return checksum
}

func BuildDenseGraph(n int) *DenseNode {
	var head *DenseNode
	for i := 0; i < n; i++ {
		node := new(DenseNode)
		node.Next = head
		node.Left = head
		if head != nil {
			node.Right = head.Next
		}
		node.Back = head
		node.Value = i + 3
		head = node
	}
	return head
}

func DenseGraphChecksum(head *DenseNode) int {
	checksum := 0
	for head != nil {
		checksum = (checksum*19 + head.Value) % 1000000007
		if head.Left != nil {
			checksum += head.Left.Value * 3
		}
		if head.Right != nil {
			checksum += head.Right.Value * 5
		}
		if head.Back != nil {
			checksum += head.Back.Value * 7
		}
		checksum %= 1000000007
		head = head.Next
	}
	return checksum
}

func LargeObjectChecksum(n int) int {
	values := make([]int, n)
	checksum := 0
	for i := 0; i < n; i++ {
		values[i] = i*7 + 5
		checksum = (checksum + (i+1)*values[i]) % 1000000007
	}
	return checksum
}

func MakeChannel(capacity int) chan int { return make(chan int, capacity) }

func Send(ch chan int, value int) { ch <- value }

func Receive(ch chan int) int { return <-ch }

func SelectReceive(first, second chan int) int {
	select {
	case value := <-first:
		return value*3 + 1
	case value := <-second:
		return value*5 + 2
	}
}
