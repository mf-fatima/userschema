import router from "express"

import { registerUser, login, verifyUser, logout, getMe , forgotPassword, resetPassword,deleteUser,  getAllUsers,updateUser } from "../controllers/user.controller.js"

import { isAdmin } from "../middlewares/isadmin.js";
import { isLoggedIn } from "../middlewares/isLoggedin.js"

const userRouter = router()

userRouter.post('/register', registerUser)
userRouter.post('/login', login)
userRouter.get('/verify/:token', verifyUser)
userRouter.post("/logout", isLoggedIn, logout)
userRouter.get("/me", isLoggedIn, getMe)
userRouter.post("/forgot-password", forgotPassword);
userRouter.post("/reset-password/:token", resetPassword);
userRouter.delete("/delete/:id", isLoggedIn, isAdmin, deleteUser);
userRouter.get("/all", isLoggedIn, isAdmin, getAllUsers);
userRouter.put("/update", isLoggedIn, updateUser);


export default userRouter