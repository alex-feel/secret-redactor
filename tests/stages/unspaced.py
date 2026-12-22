"""Made-up words and sentences of scripts written without blanks, named in English so a test reads in one language.

Each sentence constant is one token of at least 32 characters of its script with one or two ASCII digits inside.
"""

ZH = '升级到版本2以后服务器在启动时总是出现连接超时的问题请大家帮忙看看日志'
"""'After upgrading to version 2 the server always times out connecting at startup, please help look at the log' in Chinese."""
JA = 'バージョン3に更新してからサーバーの起動時に毎回接続タイムアウトが発生するようになりました'
"""'Since updating to version 3 a connection timeout occurs every time the server starts' in Japanese."""
TH = 'หลังจากอัปเกรดเป็นเวอร์ชัน2แล้วเซิร์ฟเวอร์เชื่อมต่อฐานข้อมูลไม่ได้เลย'
"""'After upgrading to version 2 the server cannot connect to the database at all' in Thai."""
LO = 'ຫຼັງຈາກອັບເດດເປັນລຸ້ນ2ແລ້ວເຊີບເວີເຊື່ອມຕໍ່ຖານຂໍ້ມູນບໍ່ໄດ້ເລີຍ'
"""'After updating to version 2 the server cannot connect to the database at all' in Lao."""
KO = '버전2로업데이트한후부터서버가시작할때마다연결시간초과오류가발생합니다'
"""'Since updating to version 2 a connection timeout occurs whenever the server starts' in Korean, without blanks."""
KO_SPACED = '버전 2로 업데이트한 후부터 서버가 시작할 때마다 연결 시간 초과 오류가 발생합니다'
"""The same Korean sentence written with blanks, as Korean is written."""
RUSSIAN_UNSPACED = ''.join(('ОбновилиСервер', '2', 'иТеперьСоединение', '3', 'ПостоянноОбрывается'))
"""'Updated server 2 and now connection 3 keeps dropping' in Russian with the blanks left out: Cyrillic is no such script."""
GERMAN_COMPOUND = 'Überprüfungsfehlermeldung2fürDatenbankverbindung3'
"""'Verification error message 2 for database connection 3' in German written as one compound: Latin with marks."""
ZH_AFTER_VERSION_LINK = '升级到3以后服务器启动时出现了连接超时的问题请帮忙看看'
"""'After upgrading to 3 the server times out connecting at startup, please help look' in Chinese, written after `版本2](`."""

KEY = '密钥'
"""'key' in Chinese."""
KEY_IS = '密钥是'
"""'the key is' in Chinese."""
SIGNING_KEY_IS = '签名密钥是'
"""'the signing key is' in Chinese."""
PASSWORD_IS = '密码是'
"""'the password is' in Chinese."""
PASSWORD = '密码'
"""'password' in Chinese."""
DO_NOT_LEAK = '请不要泄露'
"""'please do not leak it' in Chinese."""
DO_NOT_LEAK_THIS_VALUE = '请不要泄露这个值谢谢'
"""'please do not leak this value, thanks' in Chinese."""
KEEP_IT_SAFE = '请保管'
"""'please keep it safe' in Chinese."""
REMEMBER_IT = '请记住'
"""'please remember it' in Chinese."""
PLEASE_SET = '请把'
"""'please take', the words before the object of 'set ... as' in Chinese."""
SET_AS_NEW_KEY_AND_RESTART = '设置为新的密钥然后重启服务'
"""'set as the new key, then restart the service' in Chinese."""
FIRST = '第一个'
"""'the first one' in Chinese."""
SECOND = '第二个'
"""'the second one' in Chinese."""
END = '结束'
"""'end' in Chinese."""
DATABASE = '数据库'
"""'database' in Chinese."""
THEN_RESTART = '然后重启'
"""'then restart' in Chinese."""
USE = '使用'
"""'use' in Chinese."""
LOG_IN = '登录'
"""'log in' in Chinese."""
CALL = '调用'
"""'when calling' in Chinese, the word before a function name."""
RETURNED_NULL = '函数的时候返回了空值'
"""'function, it returned a null value' in Chinese, the words after a function name."""
CHINESE_DESCRIPTION = '中文说明'
"""'Chinese description' in Chinese."""
USER = '用户'
"""'user' in Chinese, a route segment."""
DETAILS = '详情'
"""'details' in Chinese, a route segment."""
VERSION = '版本'
"""'version' in Chinese."""
AFTER_THAT_THE_SERVER = '以后服务器'
"""'after that, the server' in Chinese."""
COMMIT = '提交'
"""'commit' in Chinese."""
FIXED_THIS_PROBLEM = '修复了这个问题'
"""'fixed this problem' in Chinese."""
FILE = '文件'
"""'file' in Chinese."""
UPLOADED = '已上传'
"""'has been uploaded' in Chinese."""
IMAGE = '镜像'
"""'image', as a container image, in Chinese."""
WAS_FETCHED = 'を取得しました'
"""'was fetched' in Japanese, written after the object."""
EXCEPTION = '例外'
"""'exception' in Japanese."""
FAILED_AT = 'で失敗しました'
"""'failed at' in Japanese, written after the place."""
GUIDE = '指南'
"""'guide' in Chinese, a directory name."""
INSTALL_GUIDE = '安装指南'
"""'install guide' in Chinese, a page name."""
ACCESS_TOKEN = '访问令牌'
"""'access token' in Chinese."""
PLEASE_USE = 'を使ってください'
"""'please use' in Japanese, written after the object."""
PASSWORD_KANA = 'パスワード'
"""'password' in Japanese katakana."""
TOKYO = '東京'
"""'Tokyo' in Japanese."""
TOKEN_TOPIC = '토큰은'
"""'the token' in Korean, with the topic particle glued to it."""
IS_POLITE = '입니다'
"""'is' in Korean, polite form."""
THAI_PASSWORD_IS = 'รหัสผ่านคือ'
"""'the password is' in Thai."""
THAI_POLITE_END = 'นะครับ'
"""The polite ending of a Thai sentence."""
API = '接口'
"""'interface', as an API, in Chinese."""
TIMES_OUT_AT_STARTUP = '在启动时总是出现连接超时的问题请大家帮忙看看'
"""'always times out connecting at startup, please help look' in Chinese."""
UPGRADED_TO_VERSION = '升级到版本'
"""'upgraded to version' in Chinese."""
AFTER = '以后'
"""'after' in Chinese."""
CHINESE_CHARACTER = '中'
"""One Chinese character, 'middle'."""
KATAKANA_KA = 'カ'
"""One katakana letter."""

FULLWIDTH_COLON = '\uff1a'
"""The full-width colon a Chinese or Japanese sentence writes."""
IDEOGRAPHIC_FULL_STOP = '。'
"""The full stop a Chinese or Japanese sentence ends with."""
KATAKANA_MIDDLE_DOT = '・'
"""The katakana middle dot: a mark of the script, no letter."""
