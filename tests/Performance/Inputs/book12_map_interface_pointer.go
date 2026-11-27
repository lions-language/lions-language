// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package coveragematrix

type PointerDynamic interface{}

func MakeInterfacePointerFirst(key *int) map[PointerDynamic]int {
	values := make(map[PointerDynamic]int)
	var dynamic PointerDynamic
	dynamic = key
	values[dynamic] = *key + 5
	return values
}

func MakeInterfacePointerPromoted(key *int) map[PointerDynamic]int {
	values := make(map[PointerDynamic]int)
	var scalar PointerDynamic
	scalar = 17
	values[scalar] = 173
	var dynamic PointerDynamic
	dynamic = key
	values[dynamic] = *key + 7
	return values
}

func LookupInterfacePointer(values map[PointerDynamic]int, key *int) int {
	var dynamic PointerDynamic
	dynamic = key
	return values[dynamic]*10 + len(values)
}

func LookupInterfaceScalar(values map[PointerDynamic]int, key int) int {
	var dynamic PointerDynamic
	dynamic = key
	return values[dynamic]*10 + len(values)
}

func DeleteInterfacePointer(values map[PointerDynamic]int, key *int) int {
	var dynamic PointerDynamic
	dynamic = key
	delete(values, dynamic)
	return len(values)
}

func ClearInterfacePointer(values map[PointerDynamic]int) int {
	clear(values)
	return len(values)
}
