package config

// Windows no tiene O_NOFOLLOW; la comprobación con Lstat y os.SameFile sigue rechazando los enlaces.
const oNoFollow = 0
