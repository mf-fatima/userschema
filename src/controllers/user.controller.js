import User from "../models/User.model.js"
import bcrypt from "bcrypt"
import storeCookies from "../utils/jwt.js"
import crypto from "crypto"
import nodemailer from "nodemailer"
const registerUser = async (req, res) => {
    console.log(req.body);

    const { name, email, password, role } = req.body


    if (!name || !email || !password) {
        return res.status(400).json({
            success: false,
            message: "Credentials are required"
        })

    }
    try {
        const existinguser = await User.findOne({ email })
        if (existinguser) {
            return res.status(400).json({
                success: false,
                message: "user already exist"
            })
        }
        const user = await User.create({
            name, email, password, role
        })
        if (!user) {
            return res.status(400).json({
                success: false,
                message: "user do not created"
            })
        }


        const token = crypto.randomBytes(32).toString("hex")
        user.verificationToken = token
        await user.save()

        const transporter = nodemailer.createTransport({
            host: process.env.MAILTRAP_HOST,
            port: process.env.MAILTRAP_PORT,
            auth: {
                user: process.env.MAILTRAP_USERNAME,
                pass: process.env.MAILTRAP_PASSWORD
            }
        })


        const mailOptions = {
            from: process.env.MAILTRAP_SENDER_EMAIL,
            to: user.email,
            subject: "Verify your email",
            text: `Please click on the following link to verify your email: ${process.env.BASE_URL}/api/v1/users/verify/${token}`,
        };

        await transporter.sendMail(mailOptions)






        return res.status(201).json({
            success: true,
            message: "user Createde Successfully",
            user
        })




    } catch (error) {
        return res.status(500).json({
            success: false,
            message: error.message
        })
    }
}

const login = async (req, res) => {
    const { email, password } = req.body
    if (!email || !password) {
        return res.status(400).json({
            sucess: false,
            message: "email and password are required"
        })
    }
    try {
        const user = await User.findOne({
            email
        })
        if (!user) {
            return res.status(400).json({
                success: false,
                message: "User not found"
            })
        }

        if (user.isVerified === false) {
            return res.status(400).json({
                success: false,
                message: "Please verify your email to login"
            })
        }

        const isMatched = bcrypt.compare(password, user.password)
        if (!isMatched) {
            return res.status(400).json({
                success: false,
                message: "User not LoggedIn"
            })
        }

        const payload = {
            userId: user._id,
            role: user.role
        }

        console.log("I am here to check ");



        // token storage

        storeCookies(res, payload)


        return res.status(200).json({
            success: true,
            message: "User LoggedIn Successfully"
        })
    }
    catch (error) {
        return res.status(400).json({
            success: false,
            message: "User not loggedin"
        })
    }
}

const logout = (req, res) => {

    console.log("Logout route accessed", req);

    try {
        // Clear the token cookie
        res.clearCookie("jwt", {
            httpOnly: true,
            secure: true,
            sameSite: "strict",
            maxAge: 24 * 60 * 60 * 1000
        })

        res.status(200).json({
            success: true,
            message: "Logged out successfully",
        });
    } catch (error) {
        console.error("Logout error:", error);
        res.status(500).json({
            success: false,
            message: "Error during logout",
        });
    }
}

const verifyUser = async (req, res) => {
    const { token } = req.params
    if (!token) {
        return res.status(400).json({
            success: false,
            message: "Token is required"
        })
    }
    try {

        const user = await User.findOne({ verificationToken: token })
        if (!user) {
            return res.status(400).json({
                success: false,
                message: "Invalid token"
            })
        }

        user.isVerified = true
        user.verificationToken = null
        await user.save()
        return res.status(200).json({
            success: true,
            message: "User verified successfully"
        })




    } catch (error) {
        return res.status(500).json({
            success: false,
            message: error.message
        })

    }

}

const getMe = async (req, res) => {
    console.log(req);

    const userId = req.user.userId
    if (!userId) {
        return res.status(401).json({
            success: false,
            message: "Unauthorized , please login"
        })
    }
    try {
        const user = await User.findById(userId).select("-password -verificationToken -createdAt -updatedAt -passwordResetToken -passwordResetExpires -__v")
        if (!user) {
            return res.status(404).json({
                success: false,
                message: "User not found"
            })
        }
        return res.status(200).json({
            success: true,
            user
        })

    } catch (error) {
        return res.status(500).json({
            success: false,
            message: error.message
        })
    }
}

const forgotPassword = async (req, res) => {
    const { email } = req.body;

    try {
        const user = await User.findOne({ email });
        if (!user) {
            return res.status(404).json({
                success: false,
                message: "User not found"
            });
        }

        const resetToken = crypto.randomBytes(32).toString("hex");
        const hashedToken = crypto.createHash("sha256").update(resetToken).digest("hex");

        user.resetPasswordToken = hashedToken;
        user.resetPasswordExpire = Date.now() + 15 * 60 * 1000; // 15 minutes
        await user.save();

        const resetUrl = `${process.env.BASE_URL}/api/v1/users/reset-password/${resetToken}`;

        const transporter = nodemailer.createTransport({
            host: process.env.MAILTRAP_HOST,
            port: process.env.MAILTRAP_PORT,
            auth: {
                user: process.env.MAILTRAP_USERNAME,
                pass: process.env.MAILTRAP_PASSWORD
            }
        });

        await transporter.sendMail({
            from: process.env.MAILTRAP_SENDER_EMAIL,
            to: user.email,
            subject: "Password Reset Request",
            text: `Click here to reset your password: ${resetUrl}`
        });

        return res.status(200).json({
            success: true,
            message: "Password reset link sent to your email"
        });
    } catch (error) {
        return res.status(500).json({
            success: false,
            message: error.message
        });
    }
};

// -----------------------
// RESET PASSWORD
// -----------------------
const resetPassword = async (req, res) => {
    const { token } = req.params;
    const { password } = req.body;

    try {
        const hashedToken = crypto.createHash("sha256").update(token).digest("hex");

        const user = await User.findOne({
            resetPasswordToken: hashedToken,
            resetPasswordExpire: { $gt: Date.now() }
        });

        if (!user) {
            return res.status(400).json({
                success: false,
                message: "Invalid or expired reset token"
            });
        }

        const salt = await bcrypt.genSalt(10);
        user.password = await bcrypt.hash(password, salt);

        user.resetPasswordToken = undefined;
        user.resetPasswordExpire = undefined;

        await user.save();

        return res.status(200).json({
            success: true,
            message: "Password has been reset successfully"
        });
    } catch (error) {
        console.error("Reset Password Error:", error);
        return res.status(500).json({
            success: false,
            message: "Something went wrong, please try again later"
        });
    }
};

// DELETE USER (Admin only)
// -----------------------
const deleteUser = async (req, res) => {
    try {
        const { id } = req.params;

        const user = await User.findByIdAndDelete(id);

        if (!user) {
            return res.status(404).json({
                success: false,
                message: "User not found"
            });
        }

        return res.status(200).json({
            success: true,
            message: "User deleted successfully"
        });
    } catch (error) {
        return res.status(500).json({
            success: false,
            message: error.message
        });
    }
};

// GET ALL USERS (admin only)
const getAllUsers = async (req, res) => {
  try {
    // return only fields you want — here _id, name, email, role, isVerified
    const users = await User.find({ role: { $ne: "admin" }})
      .select("_id name email role isVerified createdAt")
      .sort({ createdAt: -1 }); // newest first

    return res.status(200).json({
      success: true,
      count: users.length,
      users
    });
  } catch (error) {
    return res.status(500).json({
      success: false,
      message: error.message
    });
  }
};

// -----------------------
// UPDATE USER PROFILE
// -----------------------
const updateUser = async (req, res) => {
  const userId = req.user.userId; // from isLoggedIn middleware
  const { name, email } = req.body;

  try {
    const user = await User.findById(userId);

    if (!user) {
      return res.status(404).json({
        success: false,
        message: "User not found",
      });
    }

    // 🚨 Prevent admin profile update through this route
    if (user.role === "admin") {
      return res.status(403).json({
        success: false,
        message: "Admins cannot update profile from this route",
      });
    }

    if (email) {
      const emailExists = await User.findOne({ email, _id: { $ne: userId } });
      if (emailExists) {
        return res.status(400).json({
          success: false,
          message: "Email already in use by another account",
        });
      }
    }

    user.name = name || user.name;
    user.email = email || user.email;
    await user.save();

    return res.status(200).json({
      success: true,
      message: "Profile updated successfully",
      user: {
        _id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
        isVerified: user.isVerified,
        createdAt: user.createdAt,
        updatedAt: user.updatedAt,
      },
    });
  } catch (error) {
    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};




export {
    registerUser,
    login,
    logout,
    verifyUser,
    getMe,
    forgotPassword,
    resetPassword,
    deleteUser,
    getAllUsers,
    updateUser
}