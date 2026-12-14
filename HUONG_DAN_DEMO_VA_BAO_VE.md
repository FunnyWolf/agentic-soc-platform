# Sổ Tay Demo & Bảo Vệ Đồ Án: Agentic SOC Platform (ASP)

**Mục đích:** Tài liệu ôn tập nhanh trước khi lên bục bảo vệ, bao gồm kịch bản demo từng bước, lời dẫn giải thích cho hội đồng và bộ 9 câu hỏi vấn đáp kèm đáp án chuẩn.

---

## 1. Checklist Chuẩn Bị Trước Khi Lên Bục

1. **Khởi động hệ thống sẵn sàng:**
   ```powershell
   cd "d:\Project\SOC platform\agentic-soc-platform\deploy\asp-compose"
   docker compose up -d
   ```
2. **Mở sẵn trình duyệt tại `https://127.0.0.1:8443` và đăng nhập trước** (tránh mất thời gian gõ mật khẩu hoặc xử lý cảnh báo SSL self-signed trước hội đồng).
3. **Mở sẵn 4 tab (hoặc chuẩn bị click nhanh trên menu):**
   - Tab 1: `/dashboard` (Tổng quan)
   - Tab 2: `/cases` (Vụ việc — chọn sẵn 1 Case đã có kết quả AI hoàn chỉnh như **SSH Brute Force `T1110`** hoặc **Ransomware `T1486`**)
   - Tab 3: `/artifacts` (Thực thể — đã có 58+ IOC được bóc tách)
   - Tab 4: `/agents` (Giám sát Agent)
4. **Chuẩn bị sẵn Terminal** tại thư mục dự án để chạy `simulate_wazuh_alerts.py` khi cần demo luồng tiếp nhận alert trực tiếp.
5. **Lưu ý về API miễn phí:** Gemini Free Tier (20 requests/ngày) và Groq `on_demand` (`OTPM = 1000` tokens/phút) dễ chạm `429` nếu gọi liên tục. Do đó:
   - **Demo chính** dựa trên **dữ liệu Case đã điều tra thành công sẵn** trong PostgreSQL + **demo bắn alert để thấy Correlation & Artifact extraction**.
   - Không chạy lại cả 15 kịch bản LLM lúc đang đứng trên bục.

---

## 2. Kịch Bản Demo Chi Tiết (Từ Chạy Script Đến Giao Diện Từng Bước)

### Bước 0: Mở Terminal & Nạp biến `WEBHOOK_SHARED_SECRET`
Mở PowerShell tại thư mục gốc dự án:
```powershell
cd "d:\Project\SOC platform\agentic-soc-platform"
$env:WEBHOOK_SHARED_SECRET = (Get-Content "deploy\asp-compose\.env" | Where-Object { $_ -match "^WEBHOOK_SHARED_SECRET=" } | ForEach-Object { ($_ -split "=", 2)[1] }).Trim()
```
- **Giải thích :** *"Script giả lập phải đọc `WEBHOOK_SHARED_SECRET` để gửi qua header `X-Webhook-Secret`. Ở phía Backend, `HasWebhookSecret` dùng `secrets.compare_digest()` kiểm tra chữ ký bí mật này để chống giả mạo log từ bên ngoài."*

---

### Bước 1: Liệt kê danh sách 15 kịch bản tấn công chuẩn hóa
```powershell
python deploy\wazuh-lab\simulate_wazuh_alerts.py --list
```
- **Kết quả hiển thị:** Danh sách 15 kịch bản từ [scenarios_15_ground_truth.json](file:///d:/Project/SOC%20platform/agentic-soc-platform/backend/benchmark/scenarios_15_ground_truth.json) kèm mã `MITRE ATT&CK` và `Expected Verdict` (12 kịch bản tấn công + 3 kịch bản nền sạch Benign).
- **Giải thích :** *"Em xây dựng bộ 15 kịch bản chuẩn hóa mô phỏng log từ Wazuh SIEM (Brute Force, PowerShell, Ransomware, SQLi, Web Shell, Benign...) để kiểm thử cả luồng tiếp nhận lẫn độ chính xác của AI Agent."*

---

### Bước 2: Chạy file script bắn 1 kịch bản tấn công (Demo Live Ingestion & Correlation)
Chạy 2 lần liên tiếp cùng kịch bản `scenario_01_ssh_brute_force` để chứng minh **gom nhóm chống Alert Fatigue**:
```powershell
python deploy\wazuh-lab\simulate_wazuh_alerts.py --scenario scenario_01_ssh_brute_force
python deploy\wazuh-lab\simulate_wazuh_alerts.py --scenario scenario_01_ssh_brute_force
```
- **Kết quả trên Terminal:** Cả 2 lần đều trả về `SUCCESS (HTTP 200)` hoặc `201`.
- **Giải thích từng bước cho thầy khi script chạy:**
  1. **Gửi Payload:** Script đọc JSON cảnh báo SSH Brute Force (`rule.id: 5710`, `srcip: 198.51.100.45`, `dstuser: root`, `agent.name: ubuntu-production-web`) và `POST` tới `/api/webhook/wazuh/?direct=true`.
  2. **Chuẩn hóa & Băm tương quan (`SHA-256`):** Backend ánh xạ mức độ `level: 10` → `High`, tính `correlation_uid = corr-<sha256(5710 | time_bucket | sorted(ubuntu-production-web, root))>`.
  3. **Gom nhóm không trùng lặp:** Lần chạy thứ nhất tạo mới Case; lần chạy thứ hai ra **cùng `correlation_uid`**, khóa giao dịch bằng `pg_advisory_xact_lock` rồi **gộp Alert thứ 2 vào đúng Case đó** thay vì đẻ thêm Case rác.

*(Nếu muốn bắn toàn bộ 15 kịch bản một lượt cho thầy xem tốc độ ingestion, chạy: `python deploy\wazuh-lab\simulate_wazuh_alerts.py --scenario all`)*

---

### Bước 3: Kiểm tra kết quả trên Giao diện Web (`https://127.0.0.1:8443`)

1. **Trang Tổng quan (`/dashboard`):**
   - Chỉ vào **Active Risk Index**, **Alert Telemetry Trend**, và **MTTD / MTTA / MTTR**.
   - **Giải thích:** *"Dashboard tự động cập nhật áp lực rủi ro và thời gian phản ứng trung bình ngay khi có cảnh báo mới đổ về."*

2. **Trang Cảnh báo (`/alerts`) & Vụ việc (`/cases`):**
   - Mở `/cases` → chỉ vào Case `[Wazuh] sshd: brute force attack...`.
   - **Giải thích:** *"Dù script bắn nhiều alert giống nhau, hệ thống chỉ giữ đúng 1 Case duy nhất nhờ `correlation_uid`, giúp chuyên viên không bị quá tải cảnh báo (Alert Fatigue)."*

3. **Trang Thực thể (`/artifacts`):**
   - Chỉ vào các thực thể tự động bóc tách: `198.51.100.45` (`Actor IP`), `ubuntu-production-web` (`Target Host`), `root` (`Target Account`).
   - **Giải thích:** *"Hệ thống tự động bóc tách IOC từ log thô ra bảng Thực thể để phục vụ truy vết nhanh và làm giàu dữ liệu Threat Intelligence."*

4. **Chi tiết Vụ việc & AI Agent (`/cases/<id>`):**
   - Mở tab **Điều tra AI** của Case đã có kết quả phân tích: chỉ vào `Verdict: True Positive`, `MITRE T1110`, `Attack Chain`, `IOCs`, `Remediations`, và phần đối chiếu **Hybrid RAG**.
   - Chỉ vào nút **Chấp nhận** / **Xem xét & Ghi đè**.
   - **Giải thích:** *"AI Agent bị ép trả về đúng cấu trúc `InvestigationReport` (`structured_output`) kết hợp tri thức RAG nội bộ để chống ảo giác. Chuyên viên giữ quyền quyết định cuối cùng qua Human-in-the-Loop và mọi thao tác ghi đè đều lưu Audit Log."*

5. **Trang Giám sát Agent (`/agents`):**
   - Chỉ vào trạng thái các **Worker nền**, danh sách **LLM Provider** (hỗ trợ cả Cloud & Ollama cục bộ) và bảng lịch sử job `CaseAnalysisJob`.
   - **Giải thích:** *"Tại đây quản trị viên giám sát toàn bộ worker xử lý Redis Streams và trạng thái các lần AI chạy điều tra."*

---

## 3. Bộ Câu Hỏi Vấn Đáp & Trả Lời Chuẩn (9 Câu Trọng Tâm)

### Nhóm A: 3 Câu Hỏi Cốt Lõi Về An Toàn Thông Tin (Hay Hỏi Nhất)

#### Câu 1: Dùng Cloud LLM (Groq/Gemini) thì log nội bộ chứa IP, username, command line sẽ gửi ra ngoài — làm sao tránh lộ dữ liệu nhạy cảm?
- **Trả lời:**
  1. **Sẵn sàng chuyển sang Local LLM (On-Premise):** Hệ thống thiết kế tầng LLM theo chuẩn OpenAI-compatible. Trong [env_sync.py](file:///d:/Project/SOC%20platform/agentic-soc-platform/backend/apps/settings/env_sync.py#L96-L109) đã tích hợp sẵn preset `ollama` (`OLLAMA_BASE_URL`, `requires_api_key=False`), cho phép trỏ sang **Ollama** hoặc **vLLM** chạy hoàn toàn trong mạng nội bộ mà không cần sửa code điều tra. Cloud LLM chỉ dùng cho môi trường lab/dữ liệu mô phỏng.
  2. **Chuẩn hóa & Redaction dữ liệu:** Trước khi gửi cho LLM trong `CaseAnalysisRunner.run()` ([analysis.py](file:///d:/Project/SOC%20platform/agentic-soc-platform/backend/apps/agentic/analysis/analysis.py#L49-L62)), dữ liệu đi qua `serialize_case_for_investigation()` để lọc các trường cần thiết thay vì đẩy nguyên log thô; có thể chèn thêm lớp masking/redaction (thay IP nội bộ, username, token bằng placeholder như `<INTERNAL_IP_1>`) trước khi gọi API.

#### Câu 2: Làm sao chống ảo giác (Hallucination) và tránh AI đưa ra phán quyết/hành động sai?
- **Trả lời (3 lớp bảo vệ):**
  1. **Grounding bằng Hybrid RAG:** `build_knowledge_context()` ([analysis.py](file:///d:/Project/SOC%20platform/agentic-soc-platform/backend/apps/agentic/analysis/analysis.py#L51)) truy xuất tri thức và tiền lệ sự cố nội bộ đưa vào ngữ cảnh để AI suy luận dựa trên bằng chứng.
  2. **Ép khuôn đầu ra (`structured_output` + Pydantic):** `invoke_structured_llm_with_telemetry(..., output_schema=InvestigationReport)` ([prompts.py](file:///d:/Project/SOC%20platform/agentic-soc-platform/backend/apps/agentic/analysis/prompts.py)) bắt buộc LLM trả đúng JSON theo schema `InvestigationReport`, sai định dạng sẽ bị từ chối.
  3. **Human-in-the-Loop:** Tại `CaseDecisionView.post()` ([views.py](file:///d:/Project/SOC%20platform/agentic-soc-platform/backend/apps/agent_api/views.py#L250-L302)), chuyên viên SOC giữ quyền cuối cùng thông qua nút **Chấp nhận** (`accept_ai`) hoặc **Xem xét & Ghi đè** (`overrides`) kèm `decision_note` và audit trail.

#### Câu 3: Vì sao dùng Redis Streams và hàm băm `SHA-256(rule_id | time_bucket | sorted(key_entities))`?
- **Trả lời:**
  1. **Redis Streams (`RedisStreamClient`, [redis_stream.py](file:///d:/Project/SOC%20platform/agentic-soc-platform/backend/apps/common/redis_stream.py)):** Làm bộ đệm bất đồng bộ (`xadd` / `xreadgroup` / `xack`), tách tốc độ nhận webhook khỏi tốc độ ghi PostgreSQL và gọi LLM, giúp hệ thống không bị sập khi gặp bão cảnh báo (**Alert Floods**).
  2. **Hàm băm `SHA-256` (`generate_correlation_uid()`, [base.py](file:///d:/Project/SOC%20platform/agentic-soc-platform/backend/apps/agentic/runtime/base.py#L109-L114)):** Các alert có cùng `rule_id`, cùng cửa sổ thời gian (`_time_bucket`), và cùng tập thực thể đã sắp xếp (`sorted(keys)`) sẽ sinh ra cùng một `corr-<hash16>`. Nhờ đó hàng trăm alert lặp lại (như brute-force) được gộp vào **1 Case duy nhất**, giảm **Alert Fatigue** và tiết kiệm token LLM.

---

### Nhóm B: Câu Hỏi Về Kỹ Thuật, SOAR, Benchmark & Vận Hành

#### Câu 4: Tại sao trong benchmark 15 kịch bản có 8 kịch bản cuối lỗi 429? Nếu SOC thật nhận hàng nghìn alert/ngày thì hệ thống có hết quota không?
- **Trả lời:**
  - 8 kịch bản cuối lỗi `429` là do chạy kiểm thử trên **API Free Tier công cộng** (Gemini giới hạn 20 request/ngày, Groq gói miễn phí giới hạn 1000 output tokens/phút). Trên 7 kịch bản chạy thành công không bị chặn quota, hệ thống đạt **100% Precision, 100% Recall, 100% F1-Score và 100% MITRE ID Accuracy (7/7)**.
  - Trong thực tế triển khai, hệ thống giải quyết bằng 2 cơ chế: (1) **Correlation Hashing** gộp hàng nghìn alert trùng vào 1 Case nên chỉ gọi LLM 1 lần/Case; (2) Dùng **Local LLM (Ollama/vLLM)** hoặc Paid Tier để không bị giới hạn RPD/OTPM.

#### Câu 5: Nếu AI nhận định nhầm (False Positive) rồi chạy Playbook chặn nhầm IP server quan trọng thì sao?
- **Trả lời:** Hệ thống không để AI tự ý thực thi hành động tác động mạnh không kiểm soát. Các Playbook có mức rủi ro (`risk_level`) cao đều yêu cầu **phê duyệt thủ công (Approval Gate)** từ chuyên viên trước khi thực thi, kết hợp cơ chế Human-in-the-Loop ở bước đánh giá Case.

#### Câu 6: Tại sao dùng Hybrid RAG (Vector + Lexical) thay vì chỉ dùng Keyword hoặc chỉ dùng Vector?
- **Trả lời:** Trong ATTT, **Lexical (full-text)** rất mạnh để khớp chính xác IOC, địa chỉ IP, mã `MITRE` (`T1110`), tên tiến trình (`vssadmin.exe`); trong khi **Vector Search** hiểu được ngữ nghĩa mô tả hành vi tấn công dù khác từ ngữ. Kết hợp cả hai (và tự fallback về Lexical trên PostgreSQL khi không có embedding) giúp tăng độ chính xác và độ bền hệ thống.

#### Câu 7: Nếu doanh nghiệp đổi SIEM từ Wazuh sang Splunk hoặc Elastic thì hệ thống có phải viết lại AI Agent không?
- **Trả lời:** Không. Tầng tiếp nhận và chuẩn hóa dữ liệu được tách riêng trong `backend/apps/webhook/` ([service.py](file:///d:/Project/SOC%20platform/agentic-soc-platform/backend/apps/webhook/service.py)), ánh xạ payload đặc thù của từng SIEM về mô hình chuẩn thống nhất (`Case`, `Alert`, `Artifact`). AI Agent chỉ đọc dữ liệu đã chuẩn hóa nên hoàn toàn độc lập với SIEM nguồn.

#### Câu 8: Hệ thống kiểm soát quyền hạn (RBAC) và tính toàn vẹn nhật ký thao tác như thế nào?
- **Trả lời:** API áp dụng phân quyền theo vai trò (như `IsBusinessWriterOrReadOnly` trên `CaseDecisionView`), tách người chỉ xem và người được phép duyệt/ghi đè. Mọi thay đổi kết quả AI, ghi đè trường dữ liệu, hoặc duyệt Playbook đều đi qua `audit_actor(request.user)` để ghi nhận lịch sử kiểm toán đầy đủ (ai thực hiện, thời gian, giá trị trước và sau).

#### Câu 9: Các chỉ số MTTD, MTTA, MTTR trên Dashboard được tính từ đâu?
- **Trả lời:** Tính trực tiếp từ các mốc thời gian vòng đời bản ghi trong PostgreSQL: thời điểm phát sinh/nhận alert (`created_at`), thời điểm Case được tiếp nhận/phân tích, và thời điểm Case được đóng hoàn tất (`Resolved`). Việc tự động hóa khâu gom nhóm và tổng hợp báo cáo giúp giảm đáng kể thời gian MTTA/MTTR so với thao tác thủ công.


---

## 4. Nội Dung Trình Bày Ra Slide (10 Slide Chuẩn Bảo Vệ)

> **Mẹo trình bày:** Mỗi slide chỉ giữ **3–5 gạch đầu dòng ngắn gọn** (không copy nguyên đoạn văn), kết hợp sơ đồ kiến trúc và ảnh chụp thực tế.

### Slide 1: Trang Bìa
- **Tên đề tài:** Xây dựng Nền tảng SOC Tự hành tích hợp AI Agent (Agentic SOC Platform)
- **Từ khóa:** SIEM Ingestion, Alert Correlation, AI Investigation Agent, Hybrid RAG, SOAR, Human-in-the-Loop
- **Sinh viên thực hiện / GVHD / Thời gian bảo vệ**

### Slide 2: Đặt Vấn Đề & Bài Toán Thực Tế
- **Alert Fatigue (Quá tải cảnh báo):** Trung tâm SOC nhận hàng nghìn cảnh báo/ngày, phần lớn lặp lại hoặc dương tính giả (False Positive).
- **Xử lý thủ công chậm chạp:** Chuyên viên phải tự đối chiếu log thô, IOC, MITRE ATT&CK → kéo dài **MTTA / MTTR** (45–90 phút/case).
- **Phân mảnh công cụ:** Dữ liệu từ Wazuh, Splunk, Elastic rời rạc; thiếu tri thức tiền lệ tập trung.

### Slide 3: Mục Tiêu Đề Tài
- **Chuẩn hóa đa nguồn SIEM:** Tiếp nhận và ánh xạ cảnh báo từ Wazuh / Splunk / Kibana về mô hình thống nhất (`Case`, `Alert`, `Artifact`).
- **Giảm nhiễu & Chịu tải:** Đệm bất đồng bộ bằng **Redis Streams** và gom nhóm cảnh báo bằng hàm băm **SHA-256**.
- **Tự động điều tra bằng AI Agent:** Kết hợp **Hybrid RAG** + **Structured Output** để sinh báo cáo chuẩn hóa và ánh xạ **MITRE ATT&CK**.
- **An toàn vận hành:** Giữ quyền kiểm soát cuối cùng cho con người (**Human-in-the-Loop**) và hỗ trợ **Local LLM (Ollama/vLLM)**.

### Slide 4: Kiến Trúc Tổng Thể Hệ Thống
- **Tầng Tiếp nhận:** SIEM Webhook → `Redis Streams` (Consumer Groups chống Alert Floods).
- **Tầng Xử lý & Lưu trữ:** Django Workers → PostgreSQL (Cases, Alerts, Artifacts, Playbooks, Knowledge) + RustFS (S3 Storage).
- **Tầng AI & Tri thức:** Hybrid RAG (Vector + Lexical) + OpenAI-compatible LLM (`Groq` / `Gemini` / `Ollama`).
- **Tầng Trình diễn:** React + TypeScript Command Center (`https://127.0.0.1:8443`).
- *(Gợi ý hình ảnh: Chèn sơ đồ kiến trúc Pipeline từ trái sang phải)*

### Slide 5: Cơ Chế Chịu Tải & Gom Nhóm Cảnh Báo
- **Redis Streams (`RedisStreamClient`):**
  - Tách biệt tốc độ nhận Webhook khỏi tốc độ ghi DB và gọi LLM.
  - Đảm bảo không mất dữ liệu và không nghẽn cổ chai khi có bão cảnh báo.
- **Correlation & Deduplication Hashing (`generate_correlation_uid`):**
  - Công thức: `corr-` + 16 ký tự đầu `SHA-256(rule_id | time_bucket | sorted(key_entities))`.
  - **Hiệu quả:** Hàng trăm alert lặp lại (VD: SSH Brute Force) gom vào **1 Case duy nhất** → giảm Alert Fatigue & tiết kiệm token LLM.

### Slide 6: AI Investigation Agent & Cơ Chế Chống Ảo Giác
- **3 Lớp Bảo Vệ Độ Tin Cậy:**
  1. **Hybrid RAG:** Truy xuất tiền lệ xử lý (Vector + Full-Text) làm bằng chứng trước khi suy luận.
  2. **Structured Output (Pydantic):** Ép AI trả đúng schema `InvestigationReport` (Verdict, Severity, MITRE ID, Attack Chain, IOCs, Remediations).
  3. **Human-in-the-Loop (`CaseDecisionView`):** Chuyên viên có quyền **Chấp nhận** hoặc **Xem xét & Ghi đè**, ghi Audit Log đầy đủ.

### Slide 7: Giao Diện Vận Hành Thực Tế (Demo UI)
- **Command Center (`/dashboard`):** Active Risk Index, Alert Telemetry Trend, MTTD / MTTA / MTTR.
- **Thực thể (`/artifacts`):** Tự động trích xuất `Actor IP`, `Target Host`, `Target Account`, `Hash` (58+ bản ghi thực tế).
- **Giám sát Agent (`/agents`):** Theo dõi trạng thái Worker nền, LLM Provider và lịch sử `CaseAnalysisJob`.
- *(Gợi ý hình ảnh: Chèn ảnh chụp `artifacts_page.png` và `agents_page.png`)*

### Slide 8: Kết Quả Thực Nghiệm — Benchmark 15 Kịch Bản
- **Kiểm thử Ingestion & Chuẩn hóa (`--mode ingest`):** **15/15 (100%)** ánh xạ đúng Severity, MITRE ID và Correlation.
- **Kiểm thử Live AI Agent (`--mode agent`):**
  - **7/7 kịch bản hoàn thành** (trước khi chạm quota Free Tier 20 RPD của Gemini / 1000 OTPM của Groq):
    - **Precision:** **100.0%** | **Recall:** **100.0%** | **F1-Score:** **100.0%**
    - **MITRE ATT&CK Identification:** **7/7 (100%)** (`T1110`, `T1059.001`, `T1490`, `T1003.001`, `T1190`, `T1505.003`, `T1486`).
  - **8 kịch bản còn lại:** Chạm giới hạn `HTTP 429` của API Free Tier công cộng → minh chứng thực tế cần dùng **Local LLM** cho môi trường production.

### Slide 9: Bảo Mật Hệ Thống & So Sánh Hiệu Quả
- **Bảo mật dữ liệu:** Hỗ trợ preset **Ollama/vLLM** nội bộ (`requires_api_key=False`), chuẩn hóa payload trước khi gửi LLM, phân quyền RBAC & Audit Trail.
- **So sánh hiệu quả vận hành:**
  - Thời gian phân loại (Triage): từ **10–20 phút** (thủ công) xuống **vài giây** với AI.
  - Lọc nhiễu & gom nhóm: gom tự động cảnh báo trùng lặp thay vì xử lý thủ công từng alert.

### Slide 10: Kết Luận & Hướng Phát Triển
- **Kết luận:** Hoàn thiện nền tảng Agentic SOC Platform chạy ổn định trên Docker Compose, tích hợp đầy đủ từ Ingestion → Correlation → AI Investigation → SOAR.
- **Hướng phát triển:**
  - Tích hợp sâu Threat Intelligence thời gian thực (AlienVault OTX, AbuseIPDB, OpenCTI).
  - Triển khai **Fine-tuned SecLM** chạy on-premise hoàn toàn để tối ưu chi phí và bảo mật dữ liệu tuyệt đối.
