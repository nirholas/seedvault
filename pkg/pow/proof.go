package pow

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
)

func hashPair(l, r [32]byte) [32]byte {
	var b [64]byte
	copy(b[:32], l[:])
	copy(b[32:], r[:])
	return sha256.Sum256(b[:])
}

// MerkleRootFromProof folds a leaf hash up its sibling path (leaf level first).
func MerkleRootFromProof(leafHash [32]byte, index int64, siblings [][32]byte) [32]byte {
	node := leafHash
	for _, s := range siblings {
		if index&1 == 0 {
			node = hashPair(node, s)
		} else {
			node = hashPair(s, node)
		}
		index >>= 1
	}
	return node
}

// zeroSubtree returns the root of an all-padding subtree of the given height: BEP-52 pads
// with zero leaf hashes, so H_0 = 0^32 and H_d = SHA-256(H_{d-1} ‖ H_{d-1}).
func zeroSubtree(height int) [32]byte {
	var h [32]byte
	for i := 0; i < height; i++ {
		h = hashPair(h, h)
	}
	return h
}

// pathInLayer returns the sibling path of index in a layer of real nodes padded with pad
// (and its parents) up to width, which must be a power of two.
func pathInLayer(nodes [][32]byte, index int64, width int64, pad [32]byte) [][32]byte {
	layer := make([][32]byte, width)
	copy(layer, nodes)
	for i := int64(len(nodes)); i < width; i++ {
		layer[i] = pad
	}
	var path [][32]byte
	for len(layer) > 1 {
		path = append(path, layer[index^1])
		next := make([][32]byte, len(layer)/2)
		for i := range next {
			next[i] = hashPair(layer[2*i], layer[2*i+1])
		}
		layer = next
		index >>= 1
	}
	return path
}

// leafHashes hashes data in 16 KiB leaves (the last one may be short).
func leafHashes(data []byte) [][32]byte {
	out := make([][32]byte, 0, ceilDiv(int64(len(data)), BlockSize))
	for off := 0; off < len(data); off += BlockSize {
		end := off + BlockSize
		if end > len(data) {
			end = len(data)
		}
		out = append(out, sha256.Sum256(data[off:end]))
	}
	return out
}

// BuildProof returns the leaf's bytes and its Merkle path to the file's pieces root.
//
// For a file no larger than one piece the whole file (at most one piece) is read. For a
// larger file only the leaf's piece is read; the path above it comes from pieceLayer, the
// file's BEP-52 "piece layers" entry from the .torrent (concatenated 32-byte piece hashes).
func BuildProof(r io.ReaderAt, size, pieceLength, leaf int64, pieceLayer []byte) ([]byte, [][32]byte, error) {
	if size <= 0 || leaf < 0 || leaf >= ceilDiv(size, BlockSize) {
		return nil, nil, fmt.Errorf("pow: leaf %d outside file of %d bytes", leaf, size)
	}
	if pieceLength < BlockSize || pieceLength&(pieceLength-1) != 0 {
		return nil, nil, fmt.Errorf("pow: invalid piece length %d", pieceLength)
	}
	blocksPerPiece := pieceLength / BlockSize

	if size <= pieceLength {
		data := make([]byte, size)
		if _, err := r.ReadAt(data, 0); err != nil && !errors.Is(err, io.EOF) {
			return nil, nil, err
		}
		leaves := leafHashes(data)
		path := pathInLayer(leaves, leaf, nextPow2(int64(len(leaves))), [32]byte{})
		start := leaf * BlockSize
		return data[start : start+BlockLength(size, leaf)], path, nil
	}

	numPieces := ceilDiv(size, pieceLength)
	if int64(len(pieceLayer)) != numPieces*32 {
		return nil, nil, fmt.Errorf("pow: piece layer has %d bytes, expected %d for %d pieces", len(pieceLayer), numPieces*32, numPieces)
	}
	piece := leaf / blocksPerPiece
	off := piece * pieceLength
	n := pieceLength
	if off+n > size {
		n = size - off
	}
	data := make([]byte, n)
	if _, err := r.ReadAt(data, off); err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, err
	}
	// Within the piece: leaves padded with zero hashes to a full piece.
	inPiece := pathInLayer(leafHashes(data), leaf%blocksPerPiece, blocksPerPiece, [32]byte{})
	pieceRoot := MerkleRootFromProof(sha256.Sum256(blockOf(data, leaf%blocksPerPiece)), leaf%blocksPerPiece, inPiece)

	pieces := make([][32]byte, numPieces)
	for i := range pieces {
		copy(pieces[i][:], pieceLayer[i*32:])
	}
	if pieces[piece] != pieceRoot {
		return nil, nil, fmt.Errorf("pow: local data for piece %d does not match the torrent's piece layer (file corrupt or incomplete)", piece)
	}
	height := 0
	for w := int64(1); w < blocksPerPiece; w <<= 1 {
		height++
	}
	above := pathInLayer(pieces, piece, nextPow2(numPieces), zeroSubtree(height))
	return append([]byte(nil), blockOf(data, leaf%blocksPerPiece)...), append(inPiece, above...), nil
}

func blockOf(data []byte, i int64) []byte {
	start := i * BlockSize
	end := start + BlockSize
	if end > int64(len(data)) {
		end = int64(len(data))
	}
	return data[start:end]
}
