const http = require('http')

const express = require('express')
const fs = require('fs')
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const cookieParser = require('cookie-parser');

const app = express()
const SECRET_KEY = "azadhms_secret";

app.use(express.urlencoded({ extended: true })); // Parses HTML form submissions
app.use(express.json());
app.use(cookieParser());
app.set('view engine','ejs')

// Middleware to verify JWT and attach user to req
function checkAuth(req, res, next) {
    const token = req.cookies.token;
    if (!token) return res.redirect('/login');

    try {
        req.user = jwt.verify(token, SECRET_KEY);
        next();
    } catch (err) {
        res.redirect('/login');
    }
}

app.get('/login',(req,res)=>{
    res.render('login.ejs')
})

app.get('/superAdmin', checkAuth, (req, res) => {
    res.render('superAdmin.ejs', { user: req.user })
})

app.get('/student', checkAuth, (req, res) => {
    res.render('student.ejs', { user: req.user })
})

app.get('/rector', checkAuth, (req, res) => {
    res.render('rector.ejs', { user: req.user })
})

app.get('/hostelAdmin', checkAuth, (req, res) => {
    res.render('hostelAdmin.ejs', { user: req.user })
})

app.post('/login',(req,res)=>{
    const users = fs.readFileSync('users.json','utf-8')
    let userarray = JSON.parse(users)
    let user = userarray.find(usr=>usr.email==req.body.email && usr.role == req.body.role)
    if(user==undefined){
        res.send("User not found")
    }else if(!bcrypt.compareSync(req.body.password, user.password)){
        res.send("Invalid password")
    }else{
        const token = jwt.sign(
            { id: user.id, name: user.name, email: user.email, role: user.role },
            SECRET_KEY
        );
        res.cookie('token', token, { httpOnly: true });

        if(user.role=='superadmin'){
            res.redirect("/superAdmin")
        }else if(user.role=='student'){
            res.redirect("/student")
        }else if(user.role=='hostelAdmin'){
            res.redirect("/hostelAdmin")
        }else if(user.role=='rector'){
            res.redirect("/rector")
        }else{
            res.send("Logged in as " + user.role)
        }
    }
})

app.get('/register',(req,res)=>{
    res.render('register.ejs')
})

app.post('/register',(req,res)=>{
    const users = fs.readFileSync('users.json','utf-8')
    let userarray=JSON.parse(users)
    let user = userarray.find(usr=>usr.email==req.body.useremail)

    if(user!=undefined){
        res.send("You are already registered")
    }else{
        let hash = bcrypt.hashSync(req.body.userpassword, 6);
        userarray.push({
            id:userarray.length+1,
            name:req.body.username,
            email:req.body.useremail,
            role:req.body.role,
            password:hash,
            users:[]
        });
        fs.writeFileSync('users.json',JSON.stringify(userarray,null,2),'utf-8');
        res.redirect('/login')
    }
})

app.listen(3000,()=>{
    console.log("listening at 3000");
})
