#from numpy import complex512
import streamlit as st
import plotly.graph_objects as go
import plotly.express as px
from datetime import datetime, timedelta
import pandas as pd
import json
import asyncio
import websockets
import threading
from queue import Queue
from backend import backend

#websocket
WS_URL = "ws://localhost:8765"
update_queue = Queue()

async def connect_websocket():
    try:
        async with websockets.connect(WS_URL) as websocket:
            while True:
                try:
                    message= await websocket.recv()
                    data=json.loads(message)
                    update_queue.put(data)
                except websockets.ConnectionClosed:
                    break
                except Exception as e:
                    st.error(f"Websocket error: {str(e)}")
                    break
    except Exception as e:
        st.error(f"Could not connect to Websocket server: {str(e)}")

def start_websocket_connection():
    def run_websocket():
        asyncio.run(connect_websocket())
    
    thread= threading.Thread(target=run_websocket)
    thread.daemon= True
    thread.start()

st.set_page_config(
    page_title="NetSecOps",
    page_icon="🔐",
    layout="wide"
)

with open('D:\Projects\minor\styles.css') as f:
    st.markdown(f'<style>{f.read()}<style>',unsafe_allow_html=True)

class NetSecFront:
    def __init__(self):
        self.initialize_session_state()
        start_websocket_connection()
    
    def initialize_session_state(self):
        if 'monitoring_active' not in st.session_state:
            st.session_state.monitoring_active= False
        if 'selected_packets' not in st.session_state:
            st.session_state.selected_packets= []
    
    def render_header(self):
        st.title("NetSecOps")
        col1 ,col2 ,col3 = st.columns([2,1,1])
        with col1:
            st.write("Real-time network traffic analysis and threat detection")
        with col2:
            if st.button("Start Monitoring" if not st.session_state.monitoring_active else "Stop Monitoring"):
                if st.session_state.monitoring_active:
                    backend.stop_monitoring()
                else:
                    backend.start_monitoring()
                st.session_state.monitoring_active= not st.session_state.monitoring_active
        with col3:
            st.write("Status: "+("Active" if st.session_state.monitoring_active else "Inactive"))
    
    def render_metrics(self):
        status= backend.get_status()
        try:
            while not update_queue.empty():
                update= update_queue.get_nowait()
                if update['type'] == 'status_update':
                    status= update['data']
        except Exception as e:
            st.error(f"Error processing updates: {str(e)}")

        col1, col2, col3, col4=st.columns(4)
        with col1:
            st.metric(
                "Packets Processed",
                status['packets_processed'],
                delta=status.get('packets_delta',None)
            )
        with col2:
            st.metric(
                "Threats Detected",
                status['threats_detected'],
                delta=status.get('threat_delta',None),
                delta_color="inverse"
            )
        with col3:
            st.metric("Uptime",status['uptime'])
        with col4:
            threat_rate=(status['threats_detected']/status['packets_processed']*100
                            if status['packets_processed']>0 else 0)
            prev_rate=status.get('previous_threat_rate',threat_rate)
            st.metric(
                "Threat Rate",
                f"{threat_rate:.2f}%",
                delta=f"{threat_rate-prev_rate:.2f}%",
                delta_color="inverse"
            )
    def render_packet_visualization(self):
        packets = backend.get_packet_history()
        if not packets:
            st.warning("No packet data available")
            return
            
        # Process packets to handle 'N/A' values and ensure proper types
        processed_packets = []
        for pkt in packets:
            # Create a new dict with proper type conversion
            processed = pkt.copy()
            
            # Handle nested 'details' dictionary if it exists
            if 'details' in processed and isinstance(processed['details'], dict):
                for field in ['sport', 'dport', 'ip_len', 'ttl']:
                    if field in processed['details'] and processed['details'][field] == 'N/A':
                        processed['details'][field] = 0
            
            # Handle top-level fields
            for field in ['sport', 'dport', 'ip_len', 'ttl']:
                if field in processed and processed[field] == 'N/A':
                    processed[field] = 0
                    
            processed_packets.append(processed)
            
        # Create DataFrame from processed packets
        df = pd.DataFrame(processed_packets)
        viz_tab1, viz_tab2, viz_tab3= st.tabs(["Threat Timeline","Packet Distribution","Port Activity"])
        with viz_tab1:
            fig= go.Figure()
            fig.add_trace(go.Scatter(
                x=df['timestamp'],
                y=df['threat_score'],
                mode='lines+markers',
                name='Threat Score',
                line=dict(color='#0066cc'),
                marker=dict(
                    color=df['threat_score'].apply(
                        lambda x: '#ff3366' if x>=0.7 else '#ffaa00' if x>=0.4 else '#00cc66'
                    )
                )
            ))
            fig.update_layout(
                title="Real-time Threat Detection",
                xaxis_title="Time",
                yaxis_title="Threat Score",
                height=400,
                paper_bgcolor='rgba(0,0,0,0)',
                plot_bgcolor='rgba(0,0,0,0)',
                hovermode='x unified'
            )
            st.plotly_chart(fig,use_container_width=True)
        with viz_tab2:
            if 'proto' in df.columns:
                proto_counts=df['proto'].value_counts()
                fig=px.pie(
                    values=proto_counts.values,
                    names=proto_counts.index,
                    title="Protocol Distribution",
                    color_discrete_sequence=px.colors.qualitative.Set3
                )
                fig.update_traces(textposition='inside',textinfo='percent+label')
                fig.update_layout(height=400)
                st.plotly_chart(fig,use_container_width=True)
            with viz_tab3:
                if 'sport' in df.columns and 'dport' in df.columns:
                    port_matrix=pd.crosstab(df['sport'],df['dport'])
                    fig=px.imshow(
                        port_matrix,
                        title= "Port Activity Heatmap",
                        labels=dict(x="Destination Port",y="Source Port",color="Count")
                    )
                    fig.update_layout(height=400)
                    st.plotly_chart(fig, use_container_width=True)
        
    def render_packet_selection(self):
        packets = backend.get_packet_history()
        if not packets:
            return
        st.subheader("Packet analysis")
        
        # Create a copy of packets to avoid modifying the original
        processed_packets = []
        for pkt in packets:
            # Create a new dict with proper type conversion
            processed = pkt.copy()
            # Convert numeric fields, handling 'N/A' values
            for field in ['sport', 'dport', 'ip_len', 'ttl']:
                if field in processed and processed[field] == 'N/A':
                    processed[field] = 0  # or None if you prefer
            processed_packets.append(processed)
            
        df = pd.DataFrame(processed_packets)
        # Ensure timestamp is datetime
        if 'timestamp' in df.columns:
            df['timestamp'] = pd.to_datetime(df['timestamp'])
    
        col1, col2, col3 = st.columns(3)
        with col1:
            min_score = st.slider("Minimum Threat Score", 0.0, 1.0, 0.0)
        with col2:
            selected_proto = []
            if 'proto' in df.columns:
                selected_proto = st.multiselect("Protocol Filter", df['proto'].unique())
        with col3:
            time_range = st.selectbox("Time Range", ["Last 5 minutes","Last 15 minutes","Last 60 minutes","All"])
    
        filtered_df = df[df['threat_score'] >= min_score]
        if selected_proto:
            filtered_df = filtered_df[filtered_df['proto'].isin(selected_proto)]
        if time_range != "All":
            minutes = {"Last 5 minutes":5, "Last 15 minutes":15, "Last 60 minutes":60}[time_range]
            cutoff_time = datetime.now() - timedelta(minutes=minutes)
            filtered_df = filtered_df[filtered_df['timestamp'] > cutoff_time]
    
        st.markdown("Select Packets for Analysis")
        selected_indices = st.multiselect(
            "Choose packets to analyze",
            range(len(filtered_df)),
            format_func=lambda x: (
                f"Packet {x}| Score: {filtered_df.iloc[x]['threat_score']:.2f} | "
                f"Proto: {filtered_df.iloc[x].get('proto','N/A')} | "
                f"Time: {filtered_df.iloc[x]['timestamp'].strftime('%H:%M:%S')}"
            )
        )
        if selected_indices:
            st.session_state.selected_packets = [filtered_df.iloc[i].to_dict() for i in selected_indices]
            self.render_packet_details()
        
    def render_packet_details(self):
        if not st.session_state.selected_packets:
            return
        st.subheader("detailed Packet Analysis")
        det_tab1,det_tab2,det_tab3=st.tabs(["Packet Details","Threat Analysis","Recommendations"])

        with det_tab1:
            for i, packet in enumerate(st.session_state.selected_packets):
                severity=("high" if packet['threat_score']>=0.7 else "medium" if packet['threat_score']>=0.4 else "low")
                with st.expander(
                    f"Packet {i+1} (Risk Level: {severity.upper()})",
                    expanded=True
                ):
                    col1, col2=st.columns([2,1])
                    with col1:
                        st.markdown("#### Basic Information")
                        st.markdown(f"""
                        **Protocol:** {packet.get('proto','N/A')}  
                        **Source IP:** {packet.get('src_ip','N/A')}  
                        **Destination IP:** {packet.get('dst_ip','N/A')}  
                        **Source Port:** {packet.get('sport','N/A')}  
                        **Destination Port:** {packet.get('dport','N/A')}  
                        **Packet Length:** {packet.get('ip_len','N/A')}  
                        **TTL:** {packet.get('ttl','N/A')}
                        """)
                    with col2:
                        fig=go.Figure(go.Indicator(
                            mode="gauge+number",
                            value=packet['threat_score']*100,
                            title={'text':"Threat Score"},
                            gauge={
                                'axis':{'range':[None, 100]},
                                'bar':{'color': '#0066cc'},
                                'steps':[
                                    {'range':[0,40],'color':"#00cc66"},
                                    {'range':[40,70],'color':"#ffaa00"},
                                    {'range':[70,100],'color':"#ff3366"}
                                ]
                            }
                        ))
                        fig.update_layout(height=200, margin=dict(t=25,b=25))
                        st.plotly_chart(fig, use_container_width=True,key=f"threat_gauge_{i}")
        with det_tab2:
            selected_df=pd.DataFrame(st.session_state.selected_packets)
            col1,col2=st.columns(2)
            with col1:
                if 'proto' in selected_df.columns:
                    fig=px.pie(
                        selected_df['proto'].value_counts().reset_index(),
                        values='count',
                        names='proto',
                        title="Protocol Distribution"
                    )
                    st.plotly_chart(fig,use_container_width=True,key="proto_dist_detail")
            
            with col2:
                fig=px.histogram(
                    selected_df,
                    x='threat_score',
                    title="Threat Score Distribution"
                )
                st.plotly_chart(fig,use_container_width=True,key="threat_hist_detail")
        
        with det_tab3:
            high_risk= sum(1 for p in st.session_state.selected_packets
                            if p['threat_score']>=0.7)
            if high_risk>0:
                st.error(f"{high_risk} High Risk Packets Detected")
                st.markdown("""
                #### Recommended Action:
                1. **Immediate Actions:**
                   - Block the source IP address
                   - Update firewall rules
                   - Enable packet logging for these IPs
                2. **Investigation:**
                   - Analyze packet patterns
                   - Check for similar traffic
                   - Review system logs
                3. **Prevention:**
                   - Update security rules
                   - Monitor similar patterns
                   - Document incident
                """)
            else:
                st.success("No High Risk Packets Selected")
                st.markdown("""
                #### Preventive Measures:
                1. Continue monitoring these patterns
                2. Update baseline metrics
                3. Document normal behavior
                """)
            if st.button("Export Analysis Report"):
                self.generate_report()
    
    def generate_report(self):
        """Generate comprehensive security analysis report"""
        import json
        from datetime import datetime
        import io
        
        # Get current data
        status = backend.get_status()
        analysis = backend.get_threat_analysis()
        packets = backend.get_packet_history()
        
        # Create report data
        report_data = {
            'metadata': {
                'generated_at': datetime.now().isoformat(),
                'report_type': 'Network Security Analysis',
                'version': '1.0'
            },
            'summary': {
                'total_packets_processed': status['packets_processed'],
                'total_threats_detected': status['threats_detected'],
                'threat_rate': (status['threats_detected']/status['packets_processed']*100 
                              if status['packets_processed'] > 0 else 0),
                'monitoring_uptime': status['uptime']
            },
            'threat_analysis': analysis,
            'selected_packets': st.session_state.get('selected_packets', []),
            'recommendations': self._generate_recommendations()
        }
        
        # Create tabs for different export formats
        export_tab1, export_tab2, export_tab3 = st.tabs(["JSON Report", "CSV Data", "Summary"])
        
        with export_tab1:
            st.download_button(
                label="Download JSON Report",
                data=json.dumps(report_data, indent=2, default=str),
                file_name=f"security_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                mime="application/json"
            )
            
            # Display preview
            with st.expander("Preview Report Content"):
                st.json(report_data)
        
        with export_tab2:
            if packets:
                # Convert packets to DataFrame for CSV export
                df = pd.DataFrame(packets)
                csv = df.to_csv(index=False)
                
                st.download_button(
                    label="Download Packet Data (CSV)",
                    data=csv,
                    file_name=f"packet_data_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                    mime="text/csv"
                )
                
                # Display preview
                with st.expander("Preview CSV Data"):
                    st.dataframe(df.head(10))
            else:
                st.info("No packet data available for CSV export")
        
        with export_tab3:
            self._display_report_summary(report_data)
    
    def _generate_recommendations(self):
        """Generate security recommendations based on current data"""
        recommendations = []
        
        analysis = backend.get_threat_analysis()
        status = backend.get_status()
        
        # High threat rate recommendation
        threat_rate = (status['threats_detected']/status['packets_processed']*100 
                      if status['packets_processed'] > 0 else 0)
        
        if threat_rate > 10:
            recommendations.append({
                'priority': 'HIGH',
                'category': 'Threat Response',
                'action': 'Immediate investigation required - High threat rate detected',
                'details': f'Threat rate is {threat_rate:.2f}%, which exceeds normal thresholds'
            })
        elif threat_rate > 5:
            recommendations.append({
                'priority': 'MEDIUM',
                'category': 'Monitoring',
                'action': 'Increase monitoring frequency',
                'details': f'Threat rate is {threat_rate:.2f}%, consider enhanced monitoring'
            })
        
        # Recent high-risk threats
        high_risk_count = sum(1 for alert in analysis['recent_alerts'] 
                            if alert['threat_score'] >= 0.7)
        
        if high_risk_count > 0:
            recommendations.append({
                'priority': 'HIGH',
                'category': 'Security Response',
                'action': f'Block {high_risk_count} high-risk source IPs',
                'details': 'Recent high-threat packets detected - immediate action recommended'
            })
        
        # Protocol-specific recommendations
        packets = backend.get_packet_history()
        if packets:
            proto_counts = {}
            for packet in packets:
                proto = packet.get('proto', 'Unknown')
                proto_counts[proto] = proto_counts.get(proto, 0) + 1
            
            if proto_counts.get('Unknown', 0) > len(packets) * 0.1:
                recommendations.append({
                    'priority': 'LOW',
                    'category': 'Protocol Analysis',
                    'action': 'Review unknown protocol traffic',
                    'details': f'{proto_counts.get("Unknown", 0)} packets with unknown protocols detected'
                })
        
        if not recommendations:
            recommendations.append({
                'priority': 'INFO',
                'category': 'Status',
                'action': 'System operating normally',
                'details': 'No immediate security concerns detected'
            })
        
        return recommendations
    
    def _display_report_summary(self, report_data):
        """Display a formatted summary of the report"""
        st.subheader("Report Summary")
        
        # Key metrics
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            st.metric(
                "Total Packets",
                f"{report_data['summary']['total_packets_processed']:,}"
            )
        
        with col2:
            st.metric(
                "Threats Detected",
                report_data['summary']['total_threats_detected']
            )
        
        with col3:
            st.metric(
                "Threat Rate",
                f"{report_data['summary']['threat_rate']:.2f}%"
            )
        
        with col4:
            st.metric(
                "Uptime",
                report_data['summary']['monitoring_uptime']
            )
        
        # Recommendations
        st.subheader("Security Recommendations")
        
        for i, rec in enumerate(report_data['recommendations'], 1):
            priority_color = {
                'HIGH': 'red',
                'MEDIUM': 'orange',
                'LOW': 'yellow',
                'INFO': 'blue'
            }.get(rec['priority'], 'gray')
            
            with st.expander(f"{i}. {rec['action']} ({rec['priority']})"):
                st.markdown(f"**Category:** {rec['category']}")
                st.markdown(f"**Priority:** {rec['priority']}")
                st.markdown(f"**Details:** {rec['details']}")
    
    def render_threat_analysis(self):
        analysis=backend.get_threat_analysis()
        st.subheader("Threat Analysis")
        ana_tab1,ana_tab2,ana_tab3=st.tabs([
            "Active threats","Threat Score Analysis","Recommendations"
        ])
        with ana_tab1:
            col1,col2=st.columns(2)
            with col1:
                st.markdown("Recent Alerts")
                if analysis['recent_alerts']:
                    for alert in analysis['recent_alerts'][-5:]:
                        severity= "high" if alert['threat_score']>=0.7 else "medium" if alert['threat_score']>=0.4 else "low"
                        st.markdown(
                            f"""
                            <div class="alert threat-{severity}">
                                <h4>Threat Detected</h4>
                                <p>Time: {alert['timestamp']}<br>
                                Score: <span class="threat-{severity}">{alert['threat_score']:.2f}</span></p>
                            </div>
                            """,
                            unsafe_allow_html=True
                        )
                else:
                    st.info("No recent alerts detected")
            with col2:
                st.markdown("Threat Summary")
                if analysis['recent_alerts']:
                    active_threats=sum(1 for alert in analysis['recent_alerts']
                                    if alert['threat_score']>=0.7)
                    st.metric(
                        "Active High Risk Threats",
                        active_threats,
                        delta=None,
                        delta_color="inverse"
                    )
                    latest_score=analysis['recent_alerts'][-1]['threat_score']
                    fig=go.Figure(go.Indicator(
                            mode="gauge+number",
                            value=latest_score*100,
                            number={'suffix': "%", 'font': {'size': 32}},
                            title={'text':"Threat Score"},
                            gauge={
                                'axis':{'range':[0, 100]},
                                'bar':{'color': '#0066cc'},
                                'steps':[
                                    {'range':[0, 40], 'color': "#66ff00"},
                                    {'range':[40, 70], 'color': "#ffaa00"},
                                    {'range':[70, 100], 'color': "#ff3366"}
                                ]
                            }
                        ))
                    fig.update_layout(height=250, margin=dict(t=30, b=10, l=10, r=10))
                    st.plotly_chart(fig, use_container_width=True, key="threat_gauge_main")
                else:
                    st.info("No threat data available")
        
        with ana_tab2:
            col1, col2 =st.columns(2)
            with col1:
                if analysis['threat_history']:
                    df=pd.DataFrame(analysis['threat_history'])
                    fig=px.histogram(
                        df,
                        x='threat_score',
                        title="Threat Score Distribution",
                        color_discrete_sequence=['#0066cc'],
                        nbins=20
                    )
                    fig.update_layout(
                        xaxis_title="Threat Score",
                        yaxis_title="Frequency",
                        showlegend=False
                    )
                    st.plotly_chart(fig, use_container_width=True, key="threat_dist_hist")
                else:
                    st.info("No threat history available")
            
            with col2:
                if analysis['threat_history']:
                    df=pd.DataFrame(analysis['threat_history'])
                    # Ensure timestamp is properly parsed
                    if 'timestamp' in df.columns:
                        df['timestamp'] = pd.to_datetime(df['timestamp'])
                        # Sort by timestamp for proper trend visualization
                        df = df.sort_values('timestamp')
                        
                        fig=px.line(
                            df,
                            x='timestamp',
                            y='threat_score',
                            title="Threat Score Trend",
                            color_discrete_sequence=['#0066cc']
                        )
                        fig.update_layout(
                            xaxis_title="Time",
                            yaxis_title="Threat Score"
                        )
                        st.plotly_chart(fig, use_container_width=True, key="threat_trend_line")
                    else:
                        st.warning("No timestamp data available in threat history")
                else:
                    st.info("No threat history available")
        with ana_tab3:
            st.markdown("### Security Recommendations")
            if analysis['recent_alerts']:
                threats=pd.DataFrame(analysis['recent_alerts'])
                high_risk=threats[threats['threat_score']>=0.7]
                if not high_risk.empty:
                    st.error(f"{len(high_risk)} High Risk Threats Detected")
                    st.markdown("""
                    **Recommendation Actions:**
                    1. Block suspicious IP addresses
                    2. Update firewall rules
                    3. Enable additional logging
                    4. Review system configurations
                    """)
                    
                    # Show high risk threat details
                    with st.expander("View High Risk Threats"):
                        for idx, threat in high_risk.iterrows():
                            st.markdown(f"""
                            **Threat #{idx+1}**
                            - Score: {threat['threat_score']:.2f}
                            - Time: {threat.get('timestamp', 'N/A')}
                            """)
                else:
                    st.success("No High Risk Threats")
                    st.markdown("""
                    **Preventive Measures:**
                    1. Continue monitoring
                    2. Regular security updates
                    3. Periodic configuration review
                    """)
                
                # Analyze common patterns from recent alerts
                st.markdown("### Threat Pattern Analysis")
                
                # Protocol analysis
                if 'proto' in threats.columns:
                    proto_counts = threats['proto'].value_counts()
                    st.write("**Most Common Protocols in Threats:**")
                    for proto, count in proto_counts.head(3).items():
                        st.write(f"- {proto}: {count} threats")
                
                # Time-based analysis
                if 'timestamp' in threats.columns:
                    threats['timestamp'] = pd.to_datetime(threats['timestamp'])
                    threats['hour'] = threats['timestamp'].dt.hour
                    peak_hour = threats['hour'].value_counts().idxmax()
                    st.write(f"**Peak Threat Hour:** {peak_hour}:00 - {peak_hour+1}:00")
                
                # Generate actionable recommendations
                st.markdown("### Actionable Recommendations")
                recommendations = self._generate_recommendations()
                for i, rec in enumerate(recommendations, 1):
                    priority_color = {
                        'HIGH': 'red',
                        'MEDIUM': 'orange', 
                        'LOW': 'yellow',
                        'INFO': 'blue'
                    }.get(rec['priority'], 'gray')
                    
                    st.markdown(f"""
                    <div style="border-left: 4px solid {priority_color}; padding: 10px; margin: 5px 0;">
                    <strong>{i}. {rec['action']}</strong> ({rec['priority']})<br>
                    <em>{rec['details']}</em>
                    </div>
                    """, unsafe_allow_html=True)
            else:
                st.info("No threat data available for analysis")
                st.markdown("""
                **Security Best Practices:**
                1. Enable monitoring to start detecting threats
                2. Configure firewall rules appropriately
                3. Keep systems updated with latest security patches
                4. Regular security audits and monitoring
                """)

    def render(self):
        self.render_header()
        self.render_metrics()
        tab1,tab2,tab3= st.tabs(["Monitoring","Packet Analysis","Threat Analysis"])
        with tab1:
            self.render_packet_visualization()
        with tab2:
            self.render_packet_selection()
        with tab3:
            self.render_threat_analysis()

if __name__=="__main__":
    frontend=NetSecFront()
    frontend.render()