const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs'); // ← NUEVO: Para encriptar contraseñas
const app = express();
const router = express.Router();

// MIDDLEWARE - importante: va ANTES que las rutas
app.use(express.json());

// ========================
// DEFINIR EL MODELO DE USUARIO
// ========================
const userSchema = new mongoose.Schema({
    nombre: { type: String, required: true, unique: true }, // ← unique: true para evitar duplicados
    password: { type: String, required: true }
});

// MIDDLEWARE: Encriptar la contraseña ANTES de guardar
userSchema.pre('save', async function(next) {
    // Si la contraseña no fue modificada, pasar al siguiente middleware
    if (!this.isModified('password')) return next();
    
    try {
        // Generar un "salt" de 10 rondas
        const salt = await bcrypt.genSalt(10);
        // Encriptar la contraseña
        this.password = await bcrypt.hash(this.password, salt);
        next();
    } catch (error) {
        next(error);
    }
});

// MÉTODO para comparar contraseñas (útil en el login)
userSchema.methods.comparePassword = async function(password) {
    return await bcrypt.compare(password, this.password);
};

const ModelUser = mongoose.model('User', userSchema, 'usuarios');

// ========================
// RUTAS DEL ROUTER
// ========================

// METODO DE CREAR REGISTROS (POST)
router.post('/', async (req, res) => {
    try {
        const body = req.body;
        
        // Verificar si el usuario ya existe
        const usuarioExistente = await ModelUser.findOne({ nombre: body.nombre });
        if (usuarioExistente) {
            return res.status(400).json({
                success: false,
                mensaje: "❌ El nombre de usuario ya está registrado"
            });
        }
        
        const respuesta = await ModelUser.create(body);
        res.status(201).json({
            success: true,
            mensaje: "✅ Usuario registrado exitosamente",
            usuario: {
                id: respuesta._id,
                nombre: respuesta.nombre
            }
        });
    } catch (error) {
        res.status(400).json({
            error: error.message,
            mensaje: "Error al crear el usuario"
        });
    }
});

// ========================
// NUEVO: ENDPOINT DE AUTENTICACIÓN (LOGIN)
// ========================
router.post('/login', async (req, res) => {
    try {
        const { nombre, password } = req.body;
        
        // Validar que los campos no estén vacíos
        if (!nombre || !password) {
            return res.status(400).json({
                success: false,
                mensaje: "❌ El nombre y la contraseña son obligatorios"
            });
        }
        
        // Buscar el usuario por su nombre
        const usuario = await ModelUser.findOne({ nombre });
        
        // Caso 1: Usuario no existe
        if (!usuario) {
            return res.status(401).json({
                success: false,
                mensaje: "❌ Autenticación fallida: Usuario o contraseña incorrectos"
            });
        }
        
        // Caso 2: Verificar la contraseña usando el método comparePassword
        const passwordValida = await usuario.comparePassword(password);
        
        if (!passwordValida) {
            return res.status(401).json({
                success: false,
                mensaje: "❌ Autenticación fallida: Usuario o contraseña incorrectos"
            });
        }
        
        // Caso 3: Autenticación EXITOSA
        res.status(200).json({
            success: true,
            mensaje: "✅ Autenticación satisfactoria",
            usuario: {
                id: usuario._id,
                nombre: usuario.nombre
            }
        });
        
    } catch (error) {
        res.status(500).json({
            success: false,
            mensaje: "❌ Error interno del servidor",
            error: error.message
        });
    }
});

// METODO DE CONSULTAR REGISTRO
router.get('/', async (req, res) => {
    const respuesta = await ModelUser.find({});
    res.send(respuesta);
});

// METODO DE CONSULTAR REGISTROS POR ID
router.get('/:id', async (req, res) => {
    const id = req.params.id;
    const respuesta = await ModelUser.findById({ _id: id });
    res.send(respuesta);
});

// ACTUALIZAR O MODIFICAR UN REGISTRO
router.put('/:id', async (req, res) => {
    try {
        const id = req.params.id;
        const body = req.body;
        
        // Si se está actualizando la contraseña, debe encriptarse antes de guardar
        if (body.password) {
            const salt = await bcrypt.genSalt(10);
            body.password = await bcrypt.hash(body.password, salt);
        }
        
        const respuesta = await ModelUser.findByIdAndUpdate(id, body, { new: true });
        res.json(respuesta);
    } catch (error) {
        res.status(400).json({ error: error.message });
    }
});

// ELIMINAR POR ID
router.delete('/:id', async (req, res) => {
    const id = req.params.id;
    const respuesta = await ModelUser.deleteOne({ _id: id });
    res.send(respuesta);
});

// APLICAR EL ROUTER
app.use(router);

// ========================
// CONEXIÓN A MONGODB
// ========================
const dbconnect = async () => {
    try {
        await mongoose.connect('mongodb://localhost:27017/login_adso');
        console.log("✅ Conectado exitosamente a MongoDB");
        console.log("📂 Base de datos: login_adso");
    } catch (error) {
        console.log("❌ Error conectando a MongoDB:", error);
        process.exit(1);
    }
};

dbconnect();

// ========================
// RUTA DE PRUEBA
// ========================
app.get('/', (req, res) => {
    res.send('¡Servidor funcionando correctamente!');
});

// ========================
// INICIAR SERVIDOR
// ========================
app.listen(3005, () => {
    console.log("🚀 Servidor en el puerto 3005");
    console.log("👉 http://localhost:3005");
    console.log("📝 Endpoints disponibles:");
    console.log("   POST   /register  - Registrar usuario");
    console.log("   POST   /login     - Iniciar sesión");
    console.log("   GET    /          - Obtener todos los usuarios");
    console.log("   GET    /:id       - Obtener usuario por ID");
    console.log("   PUT    /:id       - Actualizar usuario");
    console.log("   DELETE /:id       - Eliminar usuario");
});