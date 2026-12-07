package ember

type orderedNum interface {
	~int | ~int64 | ~uint16 | ~uint32 | ~uint64
}

func minVal[T orderedNum](a, b T) T {
	if a < b {
		return a
	}
	return b
}

func maxVal[T orderedNum](a, b T) T {
	if a > b {
		return a
	}
	return b
}

func clearMap[K comparable, V any](m map[K]V) {
	for k := range m {
		delete(m, k)
	}
}

func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
