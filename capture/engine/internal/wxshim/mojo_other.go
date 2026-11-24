//go:build !windows

package wxshim

// SeedMojoCore reports that the shim's mojo state word cannot be written here.
func SeedMojoCore(image uintptr, force bool) (MojoCore, error) {
	return MojoCore{}, ErrMojoCoreUnsupported
}

// MojoCoreState reports that the shim's mojo state word cannot be read here.
func MojoCoreState(image uintptr) (MojoCore, error) {
	return MojoCore{}, ErrMojoCoreUnsupported
}
