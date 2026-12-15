package pow

import (
	"errors"
	"fmt"
	"strings"

	"github.com/nirholas/seedvault/pkg/bencode"
	"github.com/nirholas/seedvault/pkg/torrentpack"
)

// TorrentMeta is what mining needs from a .torrent: the on-disk directory name and the
// BEP-52 piece layers used to build Merkle paths without hashing whole files.
type TorrentMeta struct {
	Name        string
	PieceLayers map[[32]byte][]byte // pieces root -> concatenated piece hashes
}

// ParseTorrent parses a .torrent and checks that it hashes to wantInfoHashV2, so piece
// layers from an untrusted mirror can't be swapped (BEP-52 piece layers aren't covered by
// the infohash, which is why each layer is also checked against its pieces root below).
func ParseTorrent(raw []byte, wantInfoHashV2 string) (*TorrentMeta, error) {
	_, v2, err := torrentpack.VerifyTorrentInfoHashes(raw)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(v2, wantInfoHashV2) {
		return nil, fmt.Errorf("pow: torrent infohash %s does not match %s", v2, wantInfoHashV2)
	}
	v, err := bencode.Unmarshal(raw)
	if err != nil {
		return nil, err
	}
	root, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("pow: torrent root is not a dictionary")
	}
	info, ok := root["info"].(map[string]any)
	if !ok {
		return nil, errors.New("pow: torrent has no info dictionary")
	}
	nameRaw, _ := info["name"].([]byte)
	name := string(nameRaw)
	if name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return nil, fmt.Errorf("pow: unsafe torrent name %q", name)
	}
	meta := &TorrentMeta{Name: name, PieceLayers: map[[32]byte][]byte{}}
	if layers, ok := root["piece layers"].(map[string]any); ok {
		for k, val := range layers {
			b, ok := val.([]byte)
			if len(k) != 32 || !ok || len(b)%32 != 0 {
				return nil, errors.New("pow: malformed piece layers entry")
			}
			var key [32]byte
			copy(key[:], k)
			meta.PieceLayers[key] = b
		}
	}
	return meta, nil
}

// CheckPieceLayer verifies that a piece layer folds to the file's pieces root.
func CheckPieceLayer(layer []byte, piecesRoot [32]byte, size, pieceLength int64) error {
	numPieces := ceilDiv(size, pieceLength)
	if int64(len(layer)) != numPieces*32 {
		return fmt.Errorf("pow: piece layer has %d hashes, file needs %d", len(layer)/32, numPieces)
	}
	nodes := make([][32]byte, nextPow2(numPieces))
	for i := int64(0); i < numPieces; i++ {
		copy(nodes[i][:], layer[i*32:])
	}
	height := 0
	for w := int64(1); w < pieceLength/BlockSize; w <<= 1 {
		height++
	}
	pad := zeroSubtree(height)
	for i := numPieces; i < int64(len(nodes)); i++ {
		nodes[i] = pad
	}
	for len(nodes) > 1 {
		next := make([][32]byte, len(nodes)/2)
		for i := range next {
			next[i] = hashPair(nodes[2*i], nodes[2*i+1])
		}
		nodes = next
	}
	if nodes[0] != piecesRoot {
		return errors.New("pow: piece layer does not fold to the signed pieces root")
	}
	return nil
}
