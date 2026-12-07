package ember

import "sync"

const (
	SlabSize  = 64 * 1024
	IOBufSize = 16 * 1024 // 16 KiB matching MaxDataBodySize to keep per-stream pinned memory lean
)

var (
	dataFrameBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, MaxDataBodySize)
			return &b
		},
	}
	slabPool = sync.Pool{
		New: func() any {
			b := make([]byte, SlabSize)
			return &b
		},
	}
	ioBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, IOBufSize)
			return &b
		},
	}
)

// GetDataBuf borrows a reusable MaxDataBodySize (16360B) slice pointer for DATA frame bodies.
func GetDataBuf() *[]byte {
	return dataFrameBufPool.Get().(*[]byte)
}

// PutDataBuf returns a DATA frame body buffer to the pool.
func PutDataBuf(bp *[]byte) {
	if bp == nil || cap(*bp) < MaxDataBodySize {
		return
	}
	*bp = (*bp)[:MaxDataBodySize]
	dataFrameBufPool.Put(bp)
}

// GetSlab borrows a reusable 64 KiB slab for chunked stream byte queues.
func GetSlab() *[]byte {
	return slabPool.Get().(*[]byte)
}

// PutSlab returns a 64 KiB slab to the pool.
func PutSlab(bp *[]byte) {
	if bp == nil || cap(*bp) < SlabSize {
		return
	}
	*bp = (*bp)[:SlabSize]
	slabPool.Put(bp)
}

// GetIOBuf borrows a reusable 64 KiB IO scratch buffer.
func GetIOBuf() *[]byte {
	return ioBufPool.Get().(*[]byte)
}

// PutIOBuf returns a 64 KiB IO scratch buffer to the pool.
func PutIOBuf(bp *[]byte) {
	if bp == nil || cap(*bp) < IOBufSize {
		return
	}
	*bp = (*bp)[:IOBufSize]
	ioBufPool.Put(bp)
}
