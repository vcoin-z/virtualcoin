"""VirtualCoin 4.71 • desktop wallet and integrated main network node."""
import csv
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import os
from pathlib import Path
import re
import sys

from PySide6.QtCore import (Qt, QObject, Signal, Slot, QThread, QTimer, QSize,
                           QPointF, QRectF, QBuffer, QIODevice)
from PySide6.QtCore import qVersion
from PySide6.QtGui import (QColor, QIcon, QPixmap, QPainter, QPainterPath, QPen,
                          QBrush, QLinearGradient, QPolygonF, QFontDatabase)
from PySide6.QtWidgets import (QApplication, QWidget, QFrame, QVBoxLayout, QHBoxLayout,
    QLabel, QLineEdit, QPushButton, QScrollArea, QHeaderView, QAbstractItemView,
    QTableWidget, QTableWidgetItem, QDialog, QComboBox, QFileDialog, QMessageBox,
    QCheckBox, QSizePolicy, QProgressBar, QPlainTextEdit)
IDS = ['842f63d32a5d81b244b70decac4e16f02c916d04d18be9ffe73e26b8b6b166f0',
       'bc929e1e2479cedd77020bd4402fa9bf1e2a25f29c5c97bc9d9fc751e2310b16',
       '42acf3b13ed4d90da7f6edce7c6b144d0bf1780652007a080fe184228bd44da9',
       '7f3385727dd5e85d0cfa0132b1f0ca4b85ef891c5805979f4cd4726fd3a726a3',
       '2d7c0df2f67befb50ad5f2d1e0ce806c7905126a064751f73c8a63a3a3994eb1',
       '958534422ee0e8e7ae7c252dc3cb5fbacac78595c01ed7b0ecde6b59e1981043',
       '24e6fef35cda52e50e7c040519130f212f8c8d0aae214ead7c7976b622b8dde8',
       'b5b59d025f477115fb6a376c6259122d345107eebc61438663dcdfa6e06f2aa7',
       'efa9beea83f7797e684178f71cd79fc65708f880b067f013189f5eda96294f46']

WIN = sys.platform == "win32"
HEX = re.compile("[0-9a-f]{64}")
NAME = re.compile("[A-Za-z][A-Za-z0-9]{0,31}")
RESERVED = re.compile("CON|AUX|PRN|NUL|COM[0-9]|LPT[0-9]|VC471Probe|wallets|export|blocks|chainstate|indexes|regtest", re.I)
PINNED = len(IDS)-1
APP = "VirtualCoin 4.71"
STYLE = """
QWidget { font-family:"DejaVu Sans"; font-size:14px; color:#172e3a; }
QScrollArea { border:0; }
QWidget#canvas, QScrollArea, QDialog { background:#f4f7f8; }
QFrame#rail { background:#142632; border:none; }
QFrame#header { background:white; border-bottom:1px solid #dfe8ea; }
QFrame#card { background:white; border:1px solid #dce5e8; border-radius:16px; }
QFrame#rule { background:#e3eced; border:none; }
QFrame#separator { background:#2a424f; border:none; }
QLabel#brand { color:white; font-size:20px; font-weight:700; }
QLabel#section { color:#93aebd; font-weight:700; font-size:11px; letter-spacing:1px; }
QLabel#railnote { color:#bdd1d9; font-size:12px; }
QLabel#title { font-size:28px; font-weight:700; color:#172a37; }
QLabel#subtitle { font-weight:700; font-size:17px; }
QLabel#hint { color:#506978; font-size:13px; }
QLabel#minor { color:#596f7b; font-size:12px; }
QLabel#metric { font-size:23px; font-weight:700; }
QLabel#good { color:#07705e; font-weight:600; font-size:13px; }
QLabel#status { background:#dcf7ed; padding:5px 10px; border-radius:10px; color:#006752; font-size:12px; font-weight:600; }
QLabel#warning { color:#785116; background:#fdf1d6; border-radius:10px; padding:7px 11px; font-size:13px; }
QLabel#warningText {color:#935e0a; font-size:13px;}
QLabel#danger { color:#942649; background:#fcebf1; padding:10px; border-radius:9px; }
QLabel#heroLabel { color:#c7f7eb; font-size:14px; }
QLabel#heroText { color:white; font-size:28px; font-weight:700; }
QLabel#heroNote { color:#cdedeb; font-size:13px; }
QLabel#strong { font-weight:600; }
QLabel#mono, QLineEdit#address, QPlainTextEdit { font-family:"DejaVu Sans Mono"; font-size:13px; }
QPushButton { color:#1d424a; background:#e5eff1; border:2px solid transparent; border-radius:9px; padding:7px 12px; font-weight:600; }
QPushButton:hover { background:#d5e6e8; }
QPushButton#primary { color:white; background:#087961; }
QPushButton#primary:hover { background:#045f4e; }
QPushButton#mint { color:#0d3939; background:#6ee7c5; }
QPushButton#mint:hover { background:#a1f2d8; }
QPushButton#glass { background:#245658; color:white; border:1px solid #668d8f; }
QPushButton#glass:hover { background:#326667; }
QPushButton#link { background:transparent; color:#00735f; padding:6px 4px; font-size:13px; }
QPushButton#link:hover { background:#e0f8ef; }
QPushButton#menu { color:#daebf2; background:transparent; text-align:left; font-weight:500; padding:9px 11px; }
QPushButton#menu:hover { background:#203946; }
QPushButton#menu:checked { color:#8df4d7; background:#214741; font-weight:600; }
QPushButton:focus, QPushButton#menu:focus, QPushButton#link:focus, QPushButton#primary:focus, QPushButton#mint:focus { border-color:#33bc9b; }
QPushButton:disabled, QPushButton#primary:disabled, QPushButton#link:disabled { background:#ecf0f1; color:#768890; }
QPushButton#glass:disabled { background:#285256; color:#b5caca; }
QLineEdit, QPlainTextEdit, QComboBox { color:#162c38; background:white; border:1px solid #cbd9de; border-radius:8px; padding:9px; }
QLineEdit:read-only, QPlainTextEdit { background:#f5f8f9; }
QLineEdit:focus, QComboBox:focus { border-color:#08846c; }
QTableWidget { background:white; alternate-background-color:#f6f9fa; outline:none; border:0; font-size:13px; }
QTableWidget::item { border:none; padding:0 8px; }
QTableWidget::item:selected { background:#dff6ef; color:#0c5e4d; }
QHeaderView::section { color:#526875; background:#f1f6f7; border:none; padding:9px 8px; font-size:12px; font-weight:600; }
QProgressBar { background:#e1efec; border:none; border-radius:4px; }
QProgressBar::chunk { background:#0aab87; border-radius:4px; }
"""
if WIN:
    STYLE = STYLE.replace("DejaVu Sans Mono","Consolas").replace("DejaVu Sans","Segoe UI")

def qa_failure(stage,error):
    """Keep only the first failing stage, exception class and application source line."""
    if sys.argv[1:] not in (["--self-test"],["--render-preview"],["--preview"],["--wallet-drill"]):return
    try:
        trace=error.__traceback__
        location="unknown.py:0"
        while trace:
            name=Path(trace.tb_frame.f_code.co_filename).name
            if (name in {"backend.py","gui.py","storage7.py"} and
                    trace.tb_frame.f_code.co_name not in {"require","need"}):
                location=f"{name}:{trace.tb_lineno}"
            trace=trace.tb_next
        kind=type(error).__name__
        if not re.fullmatch("[A-Za-z0-9_]{1,60}",kind):kind="Exception"
        if not re.fullmatch("[A-Za-z0-9_-]{1,40}",stage):stage="unknown"
        with open("qa-failure.txt","xb") as report:
            report.write(f"{stage} {kind} {location}\n".encode("ascii"))
    except Exception:
        pass

def require(condition):
    if not condition:
        raise ValueError("Unexpected response")

def name_ok(value):
    return isinstance(value,str) and bool(NAME.fullmatch(value)) and not RESERVED.fullmatch(value)

def secret_ok(value):
    return bool(re.fullmatch(r'[ -~]{20,512}',value)) and value.strip()==value

def amount(value, signed=False):
    text=str(value)
    require(isinstance(value,(str,int,Decimal)) and not isinstance(value,bool))
    if isinstance(value,Decimal):
        require(value.is_finite() and abs(value.as_tuple().exponent)<=24)
        text=format(value,"f")
    require(re.fullmatch(r'[+-]?[0-9]{1,18}(?:\.[0-9]{1,8})?',text))
    number=Decimal(text)
    require(signed or number>=0)
    return number

def money(value,signed=False):
    if value is None:
        return "—"
    n=amount(value,signed)
    a,b=f"{n:,.8f}".split(".")
    return ("+" if signed and n>0 else "")+a+"."+b.rstrip("0").ljust(2,"0")+" VC"

def stamp(v):
    if not v: return "—"
    return datetime.fromtimestamp(int(v),timezone.utc).strftime("%Y-%m-%d   %H:%M")

def short(v,n=12):
    return v if len(v)<=2*n+1 else v[:n]+"…"+v[-n:]

def validate_state(s):
    require(isinstance(s,dict) and type(s["height"]) is int and type(s["peers"]) is int)
    if s.get("online") is True:
        require(s["height"]>=PINNED and HEX.fullmatch(s["tip"]) and s["peers"]>=0
                and type(s["headers"]) is int and type(s["syncing"]) is bool)
        if s["height"]==PINNED:require(s["tip"]==IDS[-1])
        for block in s.get("recent",[]):
            require(PINNED<block["height"]<=s["height"])
            validate_block(block,block["height"])
    else:
        require(s["height"]==PINNED and s["tip"]==IDS[-1] and s["peers"]==0)
    require(isinstance(s["capabilities"],(list,set,tuple,frozenset)) and "block" in s["capabilities"])
    require(isinstance(s["wallets"],list) and all(name_ok(w) for w in s["wallets"]))
    require(s["wallet"] is None or name_ok(s["wallet"]))
    if s["wallet"] is not None:
        require(isinstance(s["locked"],bool))
        for key in ("balance","pending","immature"):
            if s.get(key) is not None: amount(s[key])
    require(isinstance(s.get("transactions",[]),list))
    for t in s.get("transactions",[]):
        require(HEX.fullmatch(t["txid"]) and isinstance(t["confirmations"],int))
        amount(t["amount"],True)
        stamp(t.get("time"))

def validate_block(b,h):
    require(type(h) is int and 0<=h==b["height"] and HEX.fullmatch(b["hash"]) and (h>PINNED or b["hash"]==IDS[h]))
    stamp(b.get("time"))
    if "txids" in b:
        require(isinstance(b["txids"],list) and all(HEX.fullmatch(x) for x in b["txids"]))

def gradient(x,y,x2,y2,*colors):
    grad=QLinearGradient(x,y,x2,y2)
    for i,c in enumerate(colors):
        grad.setColorAt(i/(len(colors)-1),QColor(c))
    return QBrush(grad)

def polygon(painter,coords):
    painter.drawPolygon(QPolygonF([QPointF(x,y) for x,y in coords]))

def vmark(p):
    polygon(p,[(7,13),(16,13),(25,32),(34,13),(43,13),(30,39),(20,39)])
    polygon(p,[(21,13),(29,13),(25,22)])

def logo():
    pix=QPixmap(96,96)
    pix.fill(Qt.transparent)
    p=QPainter(pix)
    p.setRenderHint(QPainter.Antialiasing)
    p.scale(96/50,96/50)
    p.setPen(Qt.NoPen)
    p.setBrush(QColor("#63e8c1"))
    p.drawRoundedRect(QRectF(0,0,50,50),14,14)
    p.setBrush(QColor("#063735"))
    vmark(p)
    p.end()
    return pix

def icon(key,col="#b9d3df"):
    pix=QPixmap(48,48)
    pix.fill(Qt.transparent)
    p=QPainter(pix)
    p.setRenderHint(QPainter.Antialiasing)
    p.scale(2,2)
    p.setPen(QPen(QColor(col),1.65,Qt.SolidLine,Qt.RoundCap,Qt.RoundJoin))
    def line(points):
        p.drawPolyline(QPolygonF([QPointF(x,y) for x,y in points]))
    if key=="home":
        for y in (3,14):
            for x in (3,14):
                p.drawRoundedRect(QRectF(x,y,7,7),1.5,1.5)
    if key=="tx":
        line([(3,7),(20,7),(16,3)])
        line([(21,17),(4,17),(8,21)])
    if key=="search":
        p.drawEllipse(QRectF(3,3,14,14))
        line([(15,15),(21,21)])
    if key=="shield":
        line([(12,2),(20,5),(20,11),(19,15),(16,19),(12,22),(8,19),(5,15),(4,11),(4,5),(12,2)])
        line([(9,11),(11,13),(15,9)])
    if key=="wallet":
        p.drawRoundedRect(QRectF(3,6,18,15),2.5,2.5)
        line([(3,10),(3,5),(5,3),(18,3),(18,6)])
        p.drawRoundedRect(QRectF(14,11,7,5),1,1)
    if key=="power":
        p.drawArc(QRectF(3,3,18,18),130*16,280*16)
        line([(12,2),(12,11)])
    if key=="refresh":
        p.drawArc(QRectF(4,4,16,16),39*16,274*16)
        line([(15,7),(19,7),(19,3)])
    if key=="plus":
        line([(4,12),(20,12)])
        line([(12,4),(12,20)])
    if key=="lock":
        p.drawRoundedRect(QRectF(4,10,16,11),2,2)
        p.drawArc(QRectF(8,3,8,11),0,180*16)
        line([(8,8),(8,10)])
        line([(16,8),(16,10)])
    if key in ("send","receive"):
        if key=="receive":
            p.translate(24,24)
            p.rotate(180)
        line([(6,18),(18,6),(18,16)])
        line([(18,6),(8,6)])
    p.end()
    return QIcon(pix)

class Hero(QFrame):
    def paintEvent(self,event):
        p=QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w,h=self.width(),self.height()
        outline=QPainterPath()
        outline.addRoundedRect(QRectF(.5,.5,w-1,h-1),16,16)
        p.setClipPath(outline)
        p.fillPath(outline,gradient(0,0,w,h,"#072f38","#0b4546","#067f70"))
        for i in range(38):
            path=QPainterPath(QPointF(0,h+20-i*.7))
            path.cubicTo(.36*w,h-80+i*4,.66*w,h+90-i*7,w+25,7+i*3)
            p.setPen(QPen(QColor(108,236,198,52),.7))
            p.drawPath(path)
        if w>=400:
            p.translate(w*.803,h*.47)
            scale=min(w*.24,h*.75)/200
            p.rotate(21)
            p.shear(0,-.15)
            p.scale(scale*.86,scale)
            p.setPen(Qt.NoPen)
            p.setBrush(gradient(-92,-95,12,104,"#184841","#78ecbf","#317565","#083e3c"))
            for i in range(13):
                p.drawEllipse(QPointF(-12+i,4-i/3),100,100)
            for radius,colors in ((100,("#e7fff4","#8dedcb","#378c79","#cffbde","#178273")),
                                  (95,("#55bd9c","#217669")),
                                  (92,("#9bf2ca","#4ec3a2","#0c6058")),
                                  (77,("#17645f","#7dd5b7")),
                                  (75,("#71dfba","#38b797","#13716a"))):
                p.setBrush(gradient(-52,-92,51,89,*colors))
                p.drawEllipse(QPointF(0,0),radius,radius)
            p.save()
            p.setPen(QPen(QColor(223,255,240,165),1.2))
            for i in range(110):
                p.drawLine(0,83,0,88)
                p.rotate(360/110)
            p.restore()
            p.setPen(Qt.NoPen)
            p.scale(3,3)
            p.translate(-25,-25)
            p.setBrush(QColor("#075449"))
            p.translate(-1,1.5)
            vmark(p)
            p.translate(1,-1.5)
            p.setBrush(gradient(15,8,32,41,"#ffffff","#d5fff5","#8edfc9"))
            vmark(p)
        p.end()

def label(text="",kind="",wrap=False):
    w=QLabel()
    w.setTextFormat(Qt.PlainText)
    w.setObjectName(kind)
    w.setWordWrap(wrap)
    w.setText(text)
    return w

def button(text,handler,kind="",symbol=None,color="#18564f"):
    b=QPushButton(text)
    b.setObjectName(kind)
    b.setCursor(Qt.PointingHandCursor)
    b.setAutoDefault(False)
    b.clicked.connect(lambda checked=False:handler())
    if symbol:
        b.setIcon(icon(symbol,color))
        b.setIconSize(QSize(18,18))
    return b

def panel(kind="card",horizontal=False,pad=20,space=11,cls=QFrame):
    box=cls()
    box.setObjectName(kind)
    layout=(QHBoxLayout if horizontal else QVBoxLayout)(box)
    layout.setContentsMargins(pad,pad,pad,pad)
    layout.setSpacing(space)
    return box,layout

def row(where,space=10):
    r=QHBoxLayout()
    r.setSpacing(space)
    where.addLayout(r)
    return r

def rule(where,kind="rule"):
    w=QFrame()
    w.setObjectName(kind)
    w.setFixedHeight(1)
    where.addWidget(w)

def metric(where,key,value,kind="strong"):
    r=row(where)
    r.addWidget(label(key,"hint"))
    r.addStretch()
    r.addWidget(label(value,kind))

def copy_line(where,text):
    r=row(where)
    line=QLineEdit(text)
    line.setObjectName("address")
    line.setReadOnly(True)
    line.setCursorPosition(0)
    line.setAccessibleName("Selected public identifier")
    r.addWidget(line,1)
    def copy():
        if not line.text():return
        try:
            QApplication.clipboard().setText(line.text())
            copy_button.setText("Copy requested")
        except Exception:
            line.setFocus()
            line.selectAll()
            copy_button.setText("Press Ctrl+C")
    copy_button=button("Copy",copy)
    line.textChanged.connect(lambda text:copy_button.setText("Copy"))
    r.addWidget(copy_button)
    return line

def table(where,fields,stretch,min_height=200):
    grid=QTableWidget(0,len(fields))
    grid.setAccessibleName("   ".join(fields))
    grid.setHorizontalHeaderLabels(fields)
    grid.setSelectionMode(QAbstractItemView.SingleSelection)
    grid.setSelectionBehavior(QAbstractItemView.SelectRows)
    grid.setEditTriggers(QAbstractItemView.NoEditTriggers)
    grid.setShowGrid(False)
    grid.setAlternatingRowColors(True)
    grid.verticalHeader().hide()
    grid.verticalHeader().setDefaultSectionSize(38)
    grid.horizontalHeader().setDefaultAlignment(Qt.AlignLeft|Qt.AlignVCenter)
    grid.horizontalHeader().setHighlightSections(False)
    for i in range(len(fields)):
        grid.horizontalHeader().setSectionResizeMode(i,QHeaderView.Stretch if i==stretch else QHeaderView.ResizeToContents)
    grid.setMinimumHeight(min_height)
    where.addWidget(grid,1)
    return grid

def fill(grid,rows):
    grid.setRowCount(len(rows))
    for i,values in enumerate(rows):
        for j,value in enumerate(values):
            item=QTableWidgetItem(str(value))
            if isinstance(value,str) and HEX.fullmatch(value):
                item.setText(short(value,14))
                item.setToolTip(value)
                item.setData(Qt.UserRole,value)
            grid.setItem(i,j,item)
    if rows:grid.setCurrentCell(0,0)

def dialog(parent,title,body,width=530):
    box=QDialog(parent)
    box.setWindowTitle("VirtualCoin  •  4.71")
    box.setMinimumWidth(width)
    layout=QVBoxLayout(box)
    layout.setContentsMargins(24,22,24,22)
    layout.setSpacing(12)
    layout.addWidget(label(title,"subtitle"))
    layout.addWidget(label(body,"hint",True))
    return box,layout

def prompt(layout,caption,limit=255,secret=False):
    layout.addWidget(label(caption,"strong"))
    entry=QLineEdit()
    entry.setAccessibleName(caption)
    if secret:
        entry.setEchoMode(QLineEdit.Password)
        entry.setContextMenuPolicy(Qt.NoContextMenu)
    # Accept one excess character so overlength submissions are rejected.
    entry.setMaxLength(limit+1)
    layout.addWidget(entry)
    return entry

def controls(box,layout,text,accept=None):
    actions=row(layout)
    actions.addStretch()
    actions.addWidget(button("Cancel",box.reject))
    b=button(text,accept or box.accept,"primary")
    actions.addWidget(b)
    return b

class Worker(QObject):
    result=Signal(str,object,bool)
    def __init__(self):
        super().__init__()
        self.native=None

    @Slot(str,object)
    def invoke(self,action,values):
        try:
            if self.native is None:
                if action=="close":
                    self.result.emit(action,{},True)
                    return
                import backend
                self.native=backend.Backend()
            data=self.native.call(action,**values)
            self.result.emit(action,data,True)
        except Exception as exc:
            qa_failure("worker-"+action,exc)
            reason=getattr(exc,"user_message",None)
            if not isinstance(reason,str) or not reason:
                reason="The local node could not complete this operation. Keep this profile for review."
            self.result.emit(action,reason[:360],False)
        finally:
            values.clear()

TITLES=["Overview","Transactions","Block explorer","Wallet security","CPU mining"]
MINING_LIMITS=(256,10000,1000000)

class Wallet(QWidget):
    request=Signal(str,object)

    def __init__(self,testing=False,render=False):
        super().__init__()
        self.testing=testing
        self.render=render
        self.exit_code=0
        self.busy=False
        self.closed=False
        self.closing=False
        self.state={}
        self.caps=set()
        self.blocks={}
        self.mining_plan=None
        self.page=0
        self.message=""
        self.setWindowTitle(APP+("  ·  Offline check" if testing else "  ·  Main network"))
        mark=logo()
        self.setWindowIcon(QIcon(mark))
        self.setObjectName("canvas")
        self.setMinimumSize(850,570)
        outer=QHBoxLayout(self)
        outer.setContentsMargins(0,0,0,0)
        outer.setSpacing(0)
        rail,side=panel("rail",pad=14,space=6)
        rail.setFixedWidth(199)
        outer.addWidget(rail)
        side.addSpacing(7)
        identity=row(side,9)
        brand=QLabel()
        brand.setPixmap(mark.scaled(34,34,Qt.KeepAspectRatio,Qt.SmoothTransformation))
        identity.addSpacing(3)
        identity.addWidget(brand)
        identity.addWidget(label("VirtualCoin","brand"))
        identity.addStretch()
        self.nav=[]
        for i,(name,key) in enumerate(zip(("Overview","Transactions","Explorer","Security","Mining"),("home","tx","search","shield","power"))):
            if i in (0,2):
                side.addSpacing(30 if i==0 else 21)
                side.addWidget(label("   "+("WALLET" if i==0 else "TOOLS"),"section"))
                side.addSpacing(4)
            b=button("  "+name,lambda i=i:self.show_page(i),"menu",key,"#b8d4db")
            b.setCheckable(True)
            self.nav.append(b)
            side.addWidget(b)
        side.addStretch()
        rule(side,"separator")
        side.addSpacing(4)
        self.power=button("  Close wallet",self.close,"menu","power","#b8d4db")
        side.addWidget(self.power)
        side.addWidget(label("   4.71  /  "+("Windows" if WIN else "Linux"),"railnote"))
        side.addSpacing(6)
        main=QVBoxLayout()
        main.setSpacing(0)
        outer.addLayout(main,1)
        top,h=panel("header",True,13,12)
        main.addWidget(top)
        h.addSpacing(8)
        em=QLabel()
        em.setPixmap(icon("wallet","#246058").pixmap(22,22))
        h.addWidget(em)
        self.wallet_text=label("Starting…","strong")
        h.addWidget(self.wallet_text)
        self.choose=button("Switch",self.load_dialog,"link")
        h.addWidget(self.choose)
        h.addStretch()
        self.network_text=label("Offline check" if testing else "Main network","warning")
        h.addWidget(self.network_text)
        self.lock_text=label("","good")
        h.addWidget(self.lock_text)
        self.lock_action=button("Lock",lambda:self.call("lock"),"","lock")
        h.addWidget(self.lock_action)
        self.view=QScrollArea()
        self.view.setWidgetResizable(True)
        main.addWidget(self.view,1)
        footer,f=panel("header",True,10,12)
        main.addWidget(footer)
        f.addSpacing(10)
        self.note=label("Opening a local node…","hint",True)
        self.progress=QProgressBar()
        self.progress.setRange(0,0)
        self.progress.setFixedSize(90,7)
        self.progress.setTextVisible(False)
        f.addWidget(self.note,1)
        self.cancel_mining=button("Stop after batch",self.stop_mining)
        self.cancel_mining.hide()
        f.addWidget(self.cancel_mining)
        f.addWidget(self.progress)
        f.addWidget(label("Offline check" if testing else "Main network  /  4.71","minor"))
        f.addSpacing(10)
        self.opening("Opening VirtualCoin","Checking the local node and original chain records.")
        self.thread=QThread(self)
        self.worker=Worker()
        self.worker.moveToThread(self.thread)
        self.request.connect(self.worker.invoke,Qt.QueuedConnection)
        self.worker.result.connect(self.finished,Qt.QueuedConnection)
        self.thread.finished.connect(self.worker.deleteLater)
        self.thread.start()
        self.lock_action.hide()
        self.choose.hide()
        self.set_ready(False)
        self.timer=QTimer(self)
        self.timer.setInterval(30000)
        self.timer.timeout.connect(self.auto_refresh)
        size=QApplication.primaryScreen().availableGeometry()
        self.resize(min(1220,size.width()-32),min(800,size.height()-68))
        if self.testing: self.resize(1200,790)
        QTimer.singleShot(0,self.start)

    def auto_refresh(self):
        if self.state and not (self.busy or self.closing or self.testing or QApplication.activeModalWidget()):
            self.call("refresh")

    def start(self):
        if not self.closing:
            self.call("open")

    def set_ready(self,ready):
        for b in self.nav:
            b.setEnabled(ready)
        self.choose.setEnabled(ready)
        self.lock_action.setEnabled(ready)
        self.view.setEnabled(ready)
        self.progress.setVisible(not ready)

    def opening(self,title,summary):
        p,body=panel("canvas",pad=38,space=12)
        body.addStretch()
        body.addWidget(label(title,"title",True))
        body.addWidget(label(summary,"hint",True))
        body.addStretch()
        self.view.setWidget(p)

    def call(self,action,**values):
        if self.busy or self.closed or (self.closing and action!="close"):return
        if action not in {"open","close","refresh"} and action not in self.caps:
            return
        self.busy=True
        self.set_ready(False)
        status={"open":"Checking the node and launch checkpoints…","refresh":"Refreshing wallet data…",
                "create":"Creating and encrypting the wallet. Keep this window open.",
                "backup":"Writing the encrypted backup…","receive":"Requesting a local address…",
                "review":"Checking payment inputs and fees…","send":"Signing and submitting the approved payment…",
                "lookup":"Reading the block from the local node…",
                "restore":"Restoring and scanning the backup. Keep this window open.",
                "close":"Shutting down the local node. Keep this window open.",
                "block":"Checking the original block history…"}
        if action in {"block","lookup"}:
            self.target=values["height"]
        if action=="mine":
            plan=self.mining_plan
            status[action]=f'Mining batch {plan["done"]//plan["batch"]+1} of {plan["limit"]//plan["batch"]}   /   {plan["limit"]:,} attempts maximum'
        self.note.setText(status.get(action,"Checking the local wallet…"))
        self.request.emit(action,values)

    def closeEvent(self,event):
        if self.closed:
            event.accept()
            return
        event.ignore()
        if self.closing:return
        self.closing=True
        self.mining_plan=None
        self.cancel_mining.hide()
        self.timer.stop()
        self.power.setEnabled(False)
        self.set_ready(False)
        self.opening("Closing VirtualCoin","Waiting for local wallet operations and a clean node shutdown.")
        self.note.setText("Keep this window open until shutdown finishes.")
        if not self.busy:
            self.call("close")

    def alert(self,text):
        box=QMessageBox(self)
        box.setWindowTitle("VirtualCoin 4.71")
        box.setTextFormat(Qt.PlainText)
        box.setText(text)
        box.setIcon(QMessageBox.Warning)
        box.exec()

    def stop(self,text):
        self.exit_code=1
        if not self.testing:
            self.alert(text)
        self.close()

    @Slot(str,object,bool)
    def finished(self,action,result,ok):
        self.busy=False
        if action=="close":
            self.thread.quit()
            self.thread.wait()
            if not ok:
                self.exit_code=1
                if not self.testing:self.alert(result)
            self.closed=True
            self.close()
            QApplication.instance().exit(self.exit_code)
            return
        if self.closing:
            if not ok:self.exit_code=1
            self.call("close")
            return
        try:
            if not ok:
                if action=="mine":
                    self.mining_plan=None
                    self.cancel_mining.hide()
                if self.testing or action in {"open","refresh","block"}:
                    self.stop(result)
                    return
                self.alert(result)
                self.call("refresh")
                return
            if action in {"open","refresh","load","create","backup","restore","lock"}:
                validate_state(result)
                require(result.get("online",False) is (not self.testing))
                self.blocks={h:b for h,b in self.blocks.items() if h<=PINNED}
                self.blocks.update({b["height"]:b for b in result.get("recent",[])})
                self.state=result
                self.caps=set(result["capabilities"])
                if action=="open":
                    self.call("block",height=0)
                    return
                if action=="backup":self.message="The encrypted backup was written. Keep your passphrase separately."
                if action=="lock":self.message="Wallet locked."
                if action in {"load","create","restore"}:
                    self.page=0
                    self.message={"load":"Wallet loaded.","create":"Wallet created. Make an encrypted backup now.",
                                  "restore":"Backup restored under a new wallet name. Check your addresses and history."}[action]
            elif action=="lookup":
                validate_block(result,self.target)
                self.blocks[self.target]=result
                self.ready()
                self.search.setText(str(self.target))
                return
            elif action=="block":
                validate_block(result,self.target)
                self.blocks[self.target]=result
                if self.target<PINNED:
                    self.call("block",height=self.target+1)
                    return
                self.call("refresh")
                return
            elif action=="receive":
                self.show_address(result)
                self.call("refresh")
                return
            elif action=="review":
                self.confirm_send(result)
                if not self.busy:self.call("refresh")
                return
            elif action=="send":
                require(HEX.fullmatch(result["txid"]))
                self.message="Submitted to the local node   "+short(result["txid"],16)
                self.receipt("Payment submitted",result["txid"],"Check Transactions for confirmations.")
                self.call("refresh")
                return
            elif action=="mine":
                self.mining_result(result["block"])
                return
            self.ready()
        except Exception as exc:
            qa_failure("ui-"+action,exc)
            self.stop("The node response or interface check failed. Keep the profile and review the build.")

    def ready(self):
        s=self.state
        wallet=s["wallet"]
        self.wallet_text.setText(wallet or "No wallet open")
        self.lock_text.setText(("Locked" if s["locked"] else "Unlocked") if wallet else "")
        self.lock_action.setVisible(bool(wallet and not s["locked"] and "lock" in self.caps))
        self.choose.setVisible(bool(s["wallets"] and "load" in self.caps))
        status=("Offline check" if self.testing else "Connecting" if not s["peers"] else
                "Synchronizing" if s["syncing"] else "Connected")
        self.network_text.setText(status)
        self.network_text.setObjectName("status" if status=="Connected" else "warning")
        self.network_text.style().polish(self.network_text)
        self.note.setText(self.message or f'9 checkpoints verified   /   {s["peers"]} peers   /   Tip {short(s["tip"],10)}')
        self.message=""
        self.set_ready(True)
        self.show_page(self.page)
        if self.testing:
            self.run_checks()
        else:
            self.timer.start()

    def show_page(self,i):
        if self.closing or self.busy:return
        self.page=i
        for j,b in enumerate(self.nav): b.setChecked(i==j)
        canvas,body=panel("canvas",pad=24,space=16)
        canvas.setMinimumWidth(790)
        line=row(body)
        line.addWidget(label(TITLES[i],"title"))
        line.addStretch()
        if self.state["wallet"] and "create" in self.caps:
            line.addWidget(button("New wallet",self.create_dialog,"","plus"))
        line.addWidget(button("Refresh",lambda:self.call("refresh"),"","refresh"))
        if i==0:self.overview(body)
        if i==1:self.activity(body)
        if i==2:self.explorer(body)
        if i==3:self.security(body)
        if i==4:self.mining(body)
        self.view.setWidget(canvas)

    def overview(self,body):
        s=self.state
        top=row(body,16)
        hero,h=panel("art",pad=24,space=12,cls=Hero)
        hero.setMinimumHeight(213)
        top.addWidget(hero,17)
        active=bool(s["wallet"])
        h.addWidget(label("Available balance" if active else "VirtualCoin wallet","heroLabel"))
        h.addStretch()
        value=money(s.get("balance")) if active else "Your local wallet"
        text=label(value,"heroText")
        if len(value)>15:text.setStyleSheet("font-size:21px;")
        h.addWidget(text)
        h.addWidget(label(("Encrypted wallet  ·  Main network" if not self.testing else "Offline check")
                          if active else "Create a new encrypted wallet.","heroNote"))
        h.addStretch()
        actions=row(h)
        if active:
            self.receive_button=button("Receive",self.receive_dialog,"mint","receive","#114843")
            self.receive_button.setEnabled("receive" in self.caps)
            actions.addWidget(self.receive_button)
            self.send_button=button("Send",self.send_dialog,"glass","send","#d1f8ef")
            self.send_button.setEnabled({"review","send"}<=self.caps)
            if not self.send_button.isEnabled():self.send_button.setToolTip("Connect to peers and wait for synchronization.")
            actions.addWidget(self.send_button)
        else:
            self.create_button=button("New wallet",self.create_dialog,"mint","plus","#0e4b42")
            self.create_button.setEnabled("create" in self.caps)
            actions.addWidget(self.create_button)
            if "restore" in self.caps:
                actions.addWidget(button("Restore",self.restore_dialog,"glass"))
            if s["wallets"] and "load" in self.caps:
                actions.addWidget(button("Open wallet",self.load_dialog,"glass"))
        actions.addStretch()
        node,n=panel(pad=20,space=11)
        node.setMinimumWidth(289)
        top.addWidget(node,10)
        r=row(n)
        r.addWidget(label("Local node","subtitle"))
        r.addStretch()
        r.addWidget(label("Isolated" if self.testing else "Main","status"))
        n.addStretch()
        metric(n,"Block height",str(s["height"]),"metric")
        bar=QProgressBar()
        bar.setRange(0,len(IDS))
        bar.setValue(len(self.blocks))
        bar.setTextVisible(False)
        bar.setFixedHeight(7)
        n.addWidget(bar)
        metric(n,"Checkpoints",f"{len(IDS)} / {len(IDS)} verified","good")
        if not self.testing:metric(n,"Header height",str(s["headers"]))
        metric(n,"Connected peers",str(s["peers"]))
        n.addStretch()
        if active:
            mid=row(body,16)
            for name,key in (("Pending","pending"),("Immature rewards","immature")):
                card,layout=panel(pad=14,space=6)
                layout.addWidget(label(name,"hint"))
                layout.addWidget(label(money(s.get(key)),"subtitle"))
                mid.addWidget(card,1)
            self.activity(body,True)
            return
        card,layout=panel(pad=18)
        body.addWidget(card,1)
        caption=row(layout)
        caption.addWidget(label("Latest blocks","subtitle"))
        caption.addStretch()
        caption.addWidget(button("Open explorer",lambda:self.show_page(2),"link"))
        grid=table(layout,["Height","Block ID","Block time · UTC","Transactions"],1,174)
        rows=[(height,b["hash"],stamp(b.get("time")),len(b["txids"]) if "txids" in b else "—")
              for height,b in sorted(self.blocks.items(),reverse=True)[:5]]
        fill(grid,rows)
        grid.cellDoubleClicked.connect(lambda i,j:self.show_page(2))
        self.recent=grid
        layout.addWidget(label("Open a wallet to see its activity. Check your backup before requesting payments.","hint",True))

    def activity(self,body,compact=False):
        rows=self.state.get("transactions",[])
        card,layout=panel(pad=18)
        body.addWidget(card,1)
        heading=row(layout)
        heading.addWidget(label("Recent activity" if compact else "Wallet history  ·  Latest 50 entries","subtitle"))
        heading.addStretch()
        if compact:
            heading.addWidget(button("View all",lambda:self.show_page(1),"link"))
        elif rows:
            heading.addWidget(button("Save CSV",self.export))
        if not rows:
            layout.addStretch()
            caption="No transactions yet" if self.state["wallet"] else "No wallet open"
            line=label(caption,"strong")
            line.setAlignment(Qt.AlignCenter)
            layout.addWidget(line)
            tip=label("Only transactions recorded by this local wallet appear here." if self.state["wallet"]
                      else "Open or create a wallet to see its activity.","hint",True)
            tip.setAlignment(Qt.AlignCenter)
            layout.addWidget(tip)
            layout.addStretch()
        else:
            if not compact:
                search=QLineEdit()
                search.setPlaceholderText("Filter by transaction ID")
                search.setAccessibleName("Filter by transaction ID")
                layout.addWidget(search)
            grid=table(layout,["Time · UTC","Transaction ID","Confirmations","Amount"],1,140)
            self.history=grid
            current=[]
            line=copy_line(layout,"") if not compact else None
            def select(*args):
                i=grid.currentRow()
                if line:line.setText(current[i]["txid"] if 0<=i<len(current) else "")
            def display(text=""):
                current[:]=[t for t in rows if text.strip().lower() in t["txid"]]
                if compact: del current[4:]
                fill(grid,[(stamp(t.get("time")),t["txid"],t["confirmations"],money(t["amount"],True)) for t in current])
                select()
            grid.currentCellChanged.connect(select)
            if not compact:search.textChanged.connect(display)
            display()
        if compact and "send" not in self.caps:
            layout.addWidget(label("Sending requires a connected, synchronized node.","warningText"))

    def explorer(self,body):
        card,layout=panel(pad=18,space=10)
        body.addWidget(card,1)
        top=row(layout)
        top.addWidget(label("Verified checkpoints" if self.testing else "Local blocks","subtitle"))
        top.addStretch()
        top.addWidget(label("9 / 9 matched","status"))
        search=QLineEdit()
        if "lookup" in self.caps:
            def load_height():
                t=search.text().strip()
                if re.fullmatch("[0-9]{1,10}",t) and int(t)<=self.state["height"]:
                    self.call("lookup",height=int(t))
                else:self.alert("Enter an available block height in the search field.")
            top.addWidget(button("Load height",load_height))
            layout.addWidget(label("Filter the listed blocks, or enter a height and choose Load height to fetch another block.","hint",True))
        search.setAccessibleName("Find local block")
        search.setPlaceholderText("Search by height, block ID or transaction ID")
        layout.addWidget(search)
        grid=table(layout,["Height","Block ID","Block time · UTC","Transactions"],1,210)
        self.explorer_grid=grid
        current=[]
        details=label("","hint")
        layout.addWidget(details)
        line=copy_line(layout,"")
        self.block_id=line
        action=row(layout)
        tx=QComboBox()
        tx.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        tx.setAccessibleName("Selected transaction ID")
        action.addWidget(tx,1)
        copy=button("Copy transaction ID",lambda:self.copy_id(tx,copy))
        action.addWidget(copy)
        def select(*args):
            i=grid.currentRow()
            b=current[i] if 0<=i<len(current) else None
            details.setText(f'Block {b["height"]}   /   Full block ID' if b else "No matching local block")
            line.setText(b["hash"] if b else "")
            line.setCursorPosition(0)
            ids=b.get("txids",[]) if b else []
            tx.clear()
            tx.addItems(ids)
            tx.setVisible(bool(ids))
            copy.setVisible(bool(ids))
            copy.setText("Copy transaction ID")
        def display(text=""):
            t=text.strip().lower()
            current[:]=[b for _,b in sorted(self.blocks.items(),reverse=True)
                        if not t or str(b["height"])==t or (not t.isdigit() and (t in b["hash"] or any(t in v for v in b.get("txids",[]))))]
            fill(grid,[(b["height"],b["hash"],stamp(b.get("time")),len(b["txids"]) if "txids" in b else "—") for b in current])
            select()
        tx.currentIndexChanged.connect(lambda i:copy.setText("Copy transaction ID"))
        grid.currentCellChanged.connect(select)
        search.textChanged.connect(display)
        display()
        self.search=search

    def copy_id(self,combo,control):
        if HEX.fullmatch(combo.currentText()):
            try:
                QApplication.clipboard().setText(combo.currentText())
                control.setText("Copy requested")
            except Exception:
                self.alert("The clipboard is unavailable.")

    def security(self,body):
        s=self.state
        current=s["wallet"]
        card,l=panel()
        body.addWidget(card)
        l.addWidget(label("Wallet protection","subtitle"))
        metric(l,"Active wallet",current or "None")
        if current:metric(l,"Wallet lock","Locked" if s["locked"] else "Unlocked")
        metric(l,"External peers",str(s["peers"]))
        rule(l)
        actions=row(l)
        if "create" in self.caps:
            actions.addWidget(button("New wallet",self.create_dialog,"primary","plus","#ffffff"))
        if "load" in self.caps and s["wallets"]:
            actions.addWidget(button("Open wallet",self.load_dialog))
        if current and "lock" in self.caps:
            lock=button("Lock now",lambda:self.call("lock"))
            lock.setEnabled(not s["locked"])
            actions.addWidget(lock)
        actions.addStretch()
        card,l=panel()
        body.addWidget(card)
        l.addWidget(label("Backup and recovery","subtitle"))
        l.addWidget(label("Back up the active wallet to a new .dat file. Store a separate copy offline. "
                          "Keep the passphrase apart from the file and test recovery independently.","hint",True))
        r=row(l)
        self.backup=button("Back up wallet",self.backup_dialog,"primary")
        self.backup.setEnabled(bool(current) and "backup" in self.caps)
        r.addWidget(self.backup)
        if "restore" in self.caps:r.addWidget(button("Restore backup",self.restore_dialog))
        r.addStretch()
        if not current:l.addWidget(label("Open a local wallet to enable backups.","minor"))
        body.addWidget(label("Keep the wallet passphrase private. A lost passphrase cannot be recovered here.","warning",True))
        body.addStretch()

    def create_dialog(self):
        if self.busy or "create" not in self.caps:return
        box,l=dialog(self,"New encrypted wallet","Use a unique passphrase and keep a separate record of it. "
                        "Make a backup before receiving funds.")
        name=prompt(l,"Wallet name",32)
        name.setPlaceholderText("Example   LocalOne")
        pw=prompt(l,"New passphrase",512,True)
        repeat=prompt(l,"Repeat passphrase",512,True)
        guide=label("Use 20–512 printable ASCII characters, with no spaces at either end.","hint",True)
        l.addWidget(guide)
        def verify():
            if not name_ok(name.text()) or name.text().lower()=="vc471probe" or name.text().casefold() in {w.casefold() for w in self.state["wallets"]}:
                guide.setText("Choose a new name with 1–32 letters or digits. Begin with a letter.")
            elif not secret_ok(pw.text()):
                guide.setText("Use 20–512 printable ASCII characters, with no spaces at either end.")
            elif pw.text()!=repeat.text():
                guide.setText("The passphrases do not match.")
            else:
                box.accept()
        controls(box,l,"Create wallet",verify)
        if box.exec()==QDialog.Accepted:
            self.call("create",name=name.text(),passphrase=pw.text())
        pw.clear()
        repeat.clear()
        box.deleteLater()

    def load_dialog(self):
        if self.busy or not self.state["wallets"] or "load" not in self.caps:return
        box,l=dialog(self,"Open a wallet","Choose a wallet in the local main network profile.")
        items=QComboBox()
        items.setAccessibleName("Available wallets")
        items.addItems([w for w in self.state["wallets"] if w!=self.state["wallet"]])
        l.addWidget(items)
        if not items.count():
            l.addWidget(label("No other wallets are available.","hint"))
        controls(box,l,"Open wallet").setEnabled(items.count()>0)
        if box.exec()==QDialog.Accepted and items.currentText():
            self.call("load",name=items.currentText())
        box.deleteLater()

    def receive_dialog(self):
        if self.busy or "receive" not in self.caps:return
        box,l=dialog(self,"Create a local address","The wallet will briefly unlock to create an ML-DSA-44 receiving address, then lock again.")
        name=prompt(l,"Address label",48)
        name.setPlaceholderText("Example   Invoice 42")
        pw=prompt(l,"Wallet passphrase",512,True)
        note=label("Labels can include letters, digits, spaces, underscores and hyphens.","hint",True)
        l.addWidget(note)
        def verify():
            if not re.fullmatch(r"[A-Za-z0-9 _-]{1,48}",name.text()) or not name.text().strip():
                note.setText("Enter a label of 1–48 letters, digits, spaces, underscores or hyphens.")
            elif not secret_ok(pw.text()):
                note.setText("Enter your local wallet passphrase.")
            else:box.accept()
        controls(box,l,"Create address",verify)
        if box.exec()==QDialog.Accepted:
            self.call("receive",label=name.text().strip(),passphrase=pw.text())
        pw.clear()
        box.deleteLater()

    def show_address(self,result):
        address=result["address"]
        require(re.fullmatch("vq1p[023456789acdefghjklmnpqrstuvwxyz]{109}",address))
        box,l=dialog(self,"Your receiving address","Verify the entire copied address before sharing it. "
                     "Update your encrypted backup after creating this address.",600)
        area=QPlainTextEdit()
        area.setPlainText(address)
        area.setReadOnly(True)
        area.setFixedHeight(95)
        l.addWidget(area)
        copy_line(l,address)
        l.addWidget(button("Done",box.accept,"primary"))
        box.exec()
        box.deleteLater()

    def restore_dialog(self):
        if self.busy or "restore" not in self.caps:return
        source,_=QFileDialog.getOpenFileName(self,"Open a trusted encrypted wallet backup",
            str(Path.home()),"Wallet backup (*.dat)",options=QFileDialog.DontUseNativeDialog)
        if not source:return
        box,l=dialog(self,"Restore encrypted wallet",
            "Use only a trusted backup from your own wallet. Recovery creates a separate wallet and scans the chain. "
            "Keep your original backup.")
        l.addWidget(label(Path(source).name,"mono",True))
        name=prompt(l,"New wallet name",32)
        hint=label("Start with a letter and use up to 32 letters or digits.","hint",True)
        l.addWidget(hint)
        def verify():
            if name_ok(name.text()) and name.text().casefold() not in {n.casefold() for n in self.state["wallets"]}:
                box.accept()
            else:hint.setText("Use an unused name with 1–32 letters or digits, starting with a letter.")
        controls(box,l,"Restore wallet",verify)
        if box.exec()==QDialog.Accepted:
            self.call("restore",name=name.text(),path=source)
        box.deleteLater()

    def receipt(self,title,identifier,body):
        box,l=dialog(self,title,body,630)
        copy_line(l,identifier)
        l.addWidget(button("Done",box.accept,"primary"))
        box.exec()
        box.deleteLater()

    def mining(self,body):
        card,l=panel()
        body.addWidget(card)
        l.addWidget(label("Mine to a wallet address","subtitle"))
        l.addWidget(label("Choose a receiving address from this wallet and a limit for CPU attempts. "
                          "The wallet stays locked. Mining stops at the first block or the selected limit.","hint",True))
        metric(l,"Block height",str(self.state["height"]))
        metric(l,"Connected peers",str(self.state["peers"]))
        rule(l)
        actions=row(l)
        if "receive" in self.caps:
            actions.addWidget(button("Create address",self.receive_dialog))
        self.mine_button=button("Set up mining",self.mine_dialog,"primary")
        self.mine_button.setEnabled(not self.testing and "mine" in self.caps)
        actions.addWidget(self.mine_button)
        actions.addStretch()
        if "mine" not in self.caps:
            l.addWidget(label("Open a wallet and wait for connected peers and synchronized headers.","warning",True))
        l.addWidget(label("A valid block is submitted to the node. Rewards depend on the active chain and maturity.","minor",True))
        body.addStretch()

    def mine_dialog(self):
        if self.testing or self.busy or self.mining_plan or "mine" not in self.caps:return
        box,l=dialog(self,"Confirm CPU mining","Use a receiving address owned by the open wallet. "
                   "Mining uses CPU and electricity. Any block found is submitted automatically.")
        name=prompt(l,"Reward address",113)
        l.addWidget(label("Attempt limit","strong"))
        options=QComboBox()
        options.setAccessibleName("Mining attempt limit")
        for count in MINING_LIMITS:
            options.addItem(f"{count:,} attempts"+("  ·  100 batches of 10,000" if count>10000 else ""),count)
        l.addWidget(options)
        l.addWidget(label("For the long session, Stop after batch finishes the current 10,000 attempts "
                          "and cancels all remaining batches.","hint",True))
        consent=QCheckBox()
        l.addWidget(consent)
        start=controls(box,l,"Start mining")
        def reset(*args):
            consent.setChecked(False)
            consent.setText(f"I approve up to {options.currentData():,} attempts for one block.")
        def gate(*args):
            start.setEnabled(consent.isChecked() and bool(re.fullmatch("vq1p[023456789acdefghjklmnpqrstuvwxyz]{109}",name.text())))
        consent.toggled.connect(gate)
        options.currentIndexChanged.connect(reset)
        name.textChanged.connect(reset)
        name.textChanged.connect(gate)
        reset()
        gate()
        if box.exec()==QDialog.Accepted and consent.isChecked() and start.isEnabled():
            limit=options.currentData()
            require(limit in MINING_LIMITS)
            self.mining_plan=dict(address=name.text(),wallet=self.state["wallet"],limit=limit,
                                  batch=min(limit,10000),done=0,cancelled=False)
            self.cancel_mining.setVisible(limit>10000)
            self.next_batch()
        box.deleteLater()

    def next_batch(self):
        plan=self.mining_plan
        require(not self.testing and not self.closing and not self.busy and "mine" in self.caps
                and plan and not plan["cancelled"] and plan["wallet"]==self.state["wallet"]
                and plan["limit"] in MINING_LIMITS and plan["done"]+plan["batch"]<=plan["limit"])
        self.call("mine",address=plan["address"],approved=True,attempts=plan["batch"])

    def stop_mining(self):
        if self.mining_plan:
            self.mining_plan["cancelled"]=True
            self.cancel_mining.hide()
            self.note.setText("Stopping mining after this batch…")

    def mining_result(self,block):
        plan=self.mining_plan
        require(plan and (block is None or HEX.fullmatch(block)))
        if block is None:
            plan["done"]+=plan["batch"]
            if not plan["cancelled"] and plan["done"]<plan["limit"]:
                self.next_batch()
                return
        self.cancel_mining.hide()
        self.mining_plan=None
        if block:
            self.receipt("Block found",block,"Check the active chain for its status.")
        else:
            status="Mining stopped" if plan["cancelled"] else "Mining complete"
            self.message=f'{status}. No block found after {plan["done"]:,} attempts.'
        self.call("refresh")

    def backup_dialog(self):
        if self.busy or "backup" not in self.caps:return
        name,_=QFileDialog.getSaveFileName(self,"Save a new encrypted wallet backup",
             str(Path.home()/(self.state["wallet"]+"-backup.dat")),"Wallet backup (*.dat)",options=QFileDialog.DontUseNativeDialog)
        if not name:return
        p=Path(name)
        if p.suffix.lower()!=".dat" or not p.is_absolute() or not p.parent.is_dir() or os.path.lexists(p):
            self.alert("Choose a new .dat file in an existing folder outside the wallet profile.")
            return
        self.call("backup",path=str(p))

    def export(self):
        name,_=QFileDialog.getSaveFileName(self,"Save displayed wallet history",
             str(Path.home()/"VirtualCoin-activity.csv"),"CSV (*.csv)",options=QFileDialog.DontUseNativeDialog)
        if not name:return
        try:
            if not Path(name).is_absolute() or Path(name).suffix.lower()!=".csv":raise ValueError()
            fd=os.open(name,os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,"O_BINARY",0),0o600)
            with os.fdopen(fd,"w",newline="",encoding="utf-8") as out:
                writer=csv.writer(out)
                writer.writerow(["UTC","Transaction ID","Confirmations","VC"])
                for tx in self.state["transactions"]:
                    writer.writerow([stamp(tx.get("time")),tx["txid"],tx["confirmations"],format(amount(tx["amount"],True),"f")])
            self.note.setText("Saved the wallet’s current transaction list. Keep this file private.")
        except (OSError,ValueError):
            self.alert("Could not save this export. Choose a new .csv file in a writable folder.")

    def send_dialog(self):
        if self.busy or not {"review","send"}<=self.caps:return
        box,l=dialog(self,"Send VC","Use a main network vq1p address. Only confirmed funds can be spent. "
                     "Review the exact transaction before signing.")
        addr=prompt(l,"Recipient address",240)
        units=prompt(l,"Amount in VC",30)
        fee_rate=prompt(l,"Fee rate in tid/vB",4)
        fee_rate.setText("2")
        note=label("Enter up to eight decimal places and a whole fee rate from 1 to 1000.","hint",True)
        l.addWidget(note)
        def verify():
            try:
                require(re.fullmatch("vq1p[023456789acdefghjklmnpqrstuvwxyz]{109}",addr.text())
                        and re.fullmatch(r"[0-9]{1,9}(?:\.[0-9]{1,8})?",units.text()) and amount(units.text())>0
                        and re.fullmatch("[0-9]{1,4}",fee_rate.text()) and 1<=int(fee_rate.text())<=1000)
                box.accept()
            except (ValueError,InvalidOperation):
                note.setText("Check the vq1p address, positive amount and fee rate from 1 to 1000.")
        controls(box,l,"Review payment",verify)
        if box.exec()==QDialog.Accepted:
            self.pending=(addr.text(),amount(units.text()),self.state["wallet"])
            self.call("review",address=addr.text(),amount=units.text(),fee_rate=int(fee_rate.text()))
        box.deleteLater()

    def confirm_send(self,result):
        address,requested,wallet=self.pending
        require({"review","send"}<=self.caps and result["address"]==address and requested==amount(result["amount"])
                and wallet==self.state["wallet"] and result["token"]
                and requested+amount(result["fee"])==amount(result["total"]))
        require(HEX.fullmatch(result["txid"]) and amount(result["fee"])>0)
        box,l=dialog(self,"Confirm payment","Verify the full recipient and the fee. Signing submits this transaction to the main network.",620)
        l.setSpacing(8)
        area=QPlainTextEdit(address)
        area.setReadOnly(True)
        area.setFixedHeight(94)
        l.addWidget(area)
        for name,value in [("Wallet",wallet),("Amount",money(requested)),("Fee",money(result["fee"])),("Total",money(result["total"]))]:
            metric(l,name,value)
        if result["change_address"]:
            require(amount(result["change"])>0 and re.fullmatch("vq1p[023456789acdefghjklmnpqrstuvwxyz]{109}",result["change_address"]))
            metric(l,"Change to this wallet",money(result["change"]))
            copy_line(l,result["change_address"])
        else:require(amount(result["change"])==0)
        pw=prompt(l,"Wallet passphrase",512,True)
        consent=QCheckBox("I verified the address, amount and total.")
        l.addWidget(consent)
        approve=controls(box,l,"Sign and broadcast")
        approve.setEnabled(False)
        def gate(*args):
            approve.setEnabled(consent.isChecked() and secret_ok(pw.text()))
        consent.toggled.connect(gate)
        pw.textChanged.connect(gate)
        if box.exec()==QDialog.Accepted and consent.isChecked() and secret_ok(pw.text()):
            self.call("send",token=result["token"],passphrase=pw.text(),approved=True)
        pw.clear()
        box.deleteLater()

    def run_checks(self):
        require(self.state["wallet"] is None and not self.state["wallets"] and not self.state.get("transactions"))
        require(len(self.blocks)==len(IDS) and self.recent.rowCount()==5)
        self.show_page(1)
        self.show_page(2)
        require(self.explorer_grid.rowCount()==len(IDS))
        for i,expected in enumerate(reversed(IDS)):
            self.explorer_grid.setCurrentCell(i,1)
            require(self.block_id.text()==expected)
        self.search.setText(IDS[3])
        require(self.explorer_grid.rowCount()==1 and self.block_id.text()==IDS[3])
        self.search.clear()
        require(self.explorer_grid.rowCount()==len(IDS))
        self.show_page(3)
        require(not self.backup.isEnabled())
        self.show_page(0)
        QApplication.processEvents()
        require(self.recent.isVisible() and self.recent.viewport().height()>=125)
        image=self.grab()
        require(not image.isNull() and image.width()>=1000 and image.height()>=700)
        pixels=image.toImage()
        ratio=image.devicePixelRatio()
        require(pixels.pixelColor(round(8*ratio),round(8*ratio)).lightness()<100 and
                pixels.pixelColor(round(240*ratio),round(18*ratio)).lightness()>180)
        if self.render:
            buf=QBuffer()
            require(buf.open(QIODevice.WriteOnly) and image.save(buf,"PNG"))
            raw=bytes(buf.data())
            buf.close()
            require(raw.startswith(b"\x89PNG\r\n\x1a\n") and 15000<len(raw)<8*1024**2)
            fd=os.open("preview.png",os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_BINARY",0),0o600)
            with os.fdopen(fd,"wb") as out:
                require(out.write(raw)==len(raw))
                out.flush()
                os.fsync(out.fileno())
        self.close()

def main():
    if sys.argv[1:]==["--wallet-drill"]:
        import backend
        return backend.rehearse(qa_failure)
    if sys.argv[1:] not in ([],["--self-test"],["--render-preview"],["--preview"]):return 2
    app=QApplication([sys.argv[0]])
    app.setStyle("Fusion")
    app.setStyleSheet(STYLE)
    app.setQuitOnLastWindowClosed(False)
    testing=len(sys.argv)>1
    try:
        require(qVersion()=="6.12.1")
        if not WIN:require({"DejaVu Sans","DejaVu Sans Mono"}.issubset(QFontDatabase.families()))
        window=Wallet(testing,sys.argv[1:] in (["--render-preview"],["--preview"]))
        def on_error(kind,error,trace):
            qa_failure("event",error)
            window.exit_code=1
            if not window.closing:window.close()
        sys.excepthook=on_error
        window.show()
        return app.exec()
    except Exception as exc:
        qa_failure("startup",exc)
        return 1

if __name__=="__main__":
    sys.exit(main())
