<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0f0c29,100:0e9f6e&height=180&section=header&text=SmartNest%20Community%20Manager&fontColor=ffffff&fontSize=38&fontAlignY=35&desc=Simple%20Gate%20and%20Community%20Management&descAlignY=58" alt="SmartNest Community Manager" />

![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=for-the-badge&logo=html5&logoColor=white) ![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black) ![Node.js](https://img.shields.io/badge/Node.js-339933?style=for-the-badge&logo=nodedotjs&logoColor=white) ![SQLite](https://img.shields.io/badge/SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white) ![Vercel](https://img.shields.io/badge/Vercel-000000?style=for-the-badge&logo=vercel&logoColor=white)

**[🚀 Live demo](https://smartnest-community-manager.vercel.app/)**

</div>

A simple gate and community app for colleges and residential buildings. People create their own accounts, the building's guard approves them, and visitors, parcels, repairs and energy records are kept in one place.

## ✨ Features

| | |
|---|---|
| 🆕 **Self sign-up** | Anyone creates an account and asks a building to approve them |
| 🛂 **Visitors** | Guard logs entries, the right people approve, overstay and repeat flags |
| 📦 **Parcels** | Logged at the gate and handed over to the right person |
| 🛠️ **Utility service** | Plumber, electrician and other repair requests |
| 💡 **Energy and accounts** | Electricity, renewable energy and money books |
| 🏛️ **Departments and labs** | Labs and rooms sit inside their department, with people in charge |
| 📊 **Building profile** | The admin sees each building month by month |

## 🔄 How it works

```mermaid
flowchart LR
    A(["Browser"]):::input --> B["Vercel function"]:::process
    B --> C[("Turso SQLite database")]:::data
    C --> B
    B --> D[/"Cards and alerts"/]:::output
    classDef input fill:#1D4ED8,stroke:#0B2A6F,color:#FFFFFF,stroke-width:2px,font-weight:bold
    classDef process fill:#6D28D9,stroke:#3B0F7A,color:#FFFFFF,stroke-width:2px,font-weight:bold
    classDef data fill:#047857,stroke:#023D2C,color:#FFFFFF,stroke-width:2px,font-weight:bold
    classDef output fill:#B45309,stroke:#5C2A04,color:#FFFFFF,stroke-width:2px,font-weight:bold
```

## ▶️ Run it

1. Open the live demo above on your phone or computer.
2. Tap **Create account**, pick your building and fill in your details.
3. Ask the guard of your building to approve you, then log in.

To host your own copy, import this repository in Vercel and add the settings `TURSO_URL`, `TURSO_TOKEN` and `SEED_KEY`.

## 🗂️ Directory structure

```text
SmartNest-Community-Manager/
├── api/
│   └── index.js
└── index.html
```

<div align="center">

Made by **[Nirban Roy](http://www.nirbanroy.com)**

</div>
