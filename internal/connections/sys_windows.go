package connections

import "os"

// Windows no tiene O_NOFOLLOW ni uid de dueño: ownerOK falla siempre (no se toca nada que no sea seguro).
const oNoFollow = 0

func fileOwner(os.FileInfo) (uint32, bool) { return 0, false }
