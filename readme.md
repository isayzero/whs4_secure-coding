# Secure Coding - Tiny Secondhand Shopping Platform

WhiteHat School 시큐어 코딩 과제로 제작한 중고거래 플랫폼입니다.
[ugonfor/secure-coding](https://github.com/ugonfor/secure-coding) 스켈레톤 코드를 기반으로,
요구 기능을 추가하고 보안 취약점을 점검·수정했습니다.

## 주요 기능
- 회원가입 / 로그인 (비밀번호 해싱, 로그인 실패 방어)
- 상품 등록 / 조회 / 수정 / 삭제 (소유자 검증)
- 상품 검색
- 실시간 전체 채팅
- 1:1 채팅
- 유저 간 송금
- 신고 기능 (누적 신고 시 자동 차단/휴면 처리)
- 관리자 페이지 (유저/상품/신고 관리)

## 환경 설정

### 1. 사전 준비
- Linux 환경 필요 (WSL / VMware / VirtualBox 등)
- Miniconda(또는 Anaconda) 설치: https://docs.anaconda.com/free/miniconda/index.html

### 2. 저장소 클론 및 패키지 설치
```bash
git clone https://github.com/isayzero/whs4_secure-coding.git
cd whs4_secure-coding
conda env create -f enviroments.yaml
conda activate secure_coding
```

## 실행 방법

```bash
python app.py
```

기본적으로 `http://localhost:5000` 에서 서버가 실행됩니다.

외부 기기에서 테스트하고 싶은 경우 ngrok을 사용할 수 있습니다:
```bash
# optional
sudo snap install ngrok
ngrok http 5000
```

## 관리자 계정 설정
회원가입 화면으로는 관리자 계정을 만들 수 없으며, DB에서 직접 권한을 부여해야 합니다.
```bash
sqlite3 market.db "UPDATE user SET is_admin = 1 WHERE username = '관리자로_지정할_아이디';"
```

## 보안 관련 주요 개선 사항
스켈레톤 코드 대비 아래 항목들을 점검하고 수정했습니다. 자세한 내용은 제출 보고서를 참고해주세요.
- 비밀번호 평문 저장 → 해시 저장 (werkzeug)
- CSRF 보호 적용 (Flask-WTF)
- 로그인 실패 횟수 제한 (5회 실패 시 5분 잠금)
- 세션 쿠키 보안 설정 (HttpOnly, SameSite)
- 채팅 메시지 서버측 검증 및 발신자 위조 방지
- 상품/신고 대상 소유자 검증
- 신고 남용 방지 (동일 대상 중복 신고 차단)
- 보안 헤더 적용 (Flask-Talisman)
- SQL 인젝션 방지 (파라미터 바인딩)
